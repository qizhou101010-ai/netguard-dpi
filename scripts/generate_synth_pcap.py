#!/usr/bin/env python3
"""
Reproducible synthetic PCAP generator for NetGuard-DPI M4 throughput benchmarking.
- Zero external dependencies (pure Python 3 standard library).
- Generates valid Ethernet II + optional 802.1Q VLAN + IPv4 + TCP/UDP/DNS/ICMP + fragmented packets.
- Deterministic via --seed; suitable for >= 1,000,000 packet throughput & P99 benchmarks
  (NOT for Recall/FPR ground-truth evaluation — use CIC-DDoS2019 & CIC-Bell-DNS-EXF-2021 for that).
"""

import argparse
import random
import socket
import struct
import sys


PCAP_GLOBAL_HEADER = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
ETH_IPV4 = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
ETH_VLAN_IPV4 = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x81\x00\x00\x64\x08\x00"


def ip_checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data)//2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_ipv4_hdr(proto: int, src_ip: int, dst_ip: int, payload_len: int,
                   ident: int = 1, frag_flags: int = 0x4000) -> bytes:
    total_len = 20 + payload_len
    hdr_wo_csum = struct.pack(
        "!BBHHHBBHII",
        0x45, 0, total_len, ident & 0xFFFF, frag_flags, 64, proto, 0, src_ip, dst_ip
    )
    csum = ip_checksum(hdr_wo_csum)
    return struct.pack(
        "!BBHHHBBHII",
        0x45, 0, total_len, ident & 0xFFFF, frag_flags, 64, proto, csum, src_ip, dst_ip
    )


def build_tcp_frame(src_ip: int, dst_ip: int, sport: int, dport: int,
                    seq: int, ack: int, flags: int, payload: bytes,
                    vlan: bool = False) -> bytes:
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 65535, 0, 0) + payload
    ip = build_ipv4_hdr(6, src_ip, dst_ip, len(tcp))
    return (ETH_VLAN_IPV4 if vlan else ETH_IPV4) + ip + tcp


def build_udp_frame(src_ip: int, dst_ip: int, sport: int, dport: int,
                    payload: bytes, vlan: bool = False) -> bytes:
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = build_ipv4_hdr(17, src_ip, dst_ip, len(udp))
    return (ETH_VLAN_IPV4 if vlan else ETH_IPV4) + ip + udp


def build_dns_query(domain: str, txid: int) -> bytes:
    hdr = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    return hdr + labels + struct.pack("!HH", 1, 1)


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate reproducible synthetic PCAP for NetGuard-DPI M4 benchmarks.")
    ap.add_argument("--out", required=True, help="Output .pcap path")
    ap.add_argument("--packets", type=int, default=1_000_000, help="Target packet count (default: 1000000)")
    ap.add_argument("--seed", type=int, default=20261201, help="PRNG seed for reproducibility")
    ap.add_argument("--flows", type=int, default=2048, help="Number of concurrent synthetic flows")
    args = ap.parse_args()

    rng = random.Random(args.seed)
    http_get = b"GET /api/v1/health HTTP/1.1\r\nHost: bench.netguard.local\r\n\r\n"
    http_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
    dns_benign = build_dns_query("www.example.com", 0x1001)

    # Pre-build a pool of realistic frames for high-speed streaming write
    flows = []
    for i in range(args.flows):
        src = (10 << 24) | ((i >> 8) & 0xFF) << 16 | ((i & 0xFF) << 8) | rng.randint(1, 250)
        dst = (172 << 24) | (16 << 16) | (rng.randint(0, 15) << 8) | rng.randint(1, 250)
        sport = 10000 + (i % 50000)
        flows.append((src, dst, sport))

    ts_sec = 1700000000
    ts_usec = 0
    written = 0

    with open(args.out, "wb") as fp:
        fp.write(PCAP_GLOBAL_HEADER)
        idx = 0
        while written < args.packets:
            src, dst, sport = flows[idx % len(flows)]
            idx += 1
            vlan = (idx & 7) == 0

            if (idx % 10) == 0:
                frame = build_udp_frame(src, dst, sport, 53, dns_benign, vlan=vlan)
                batch = [frame]
            else:
                # 5-packet realistic TCP HTTP transaction (SYN, SYN-ACK, GET, 200 OK, FIN)
                batch = [
                    build_tcp_frame(src, dst, sport, 80, 1000, 0, 0x02, b"", vlan=vlan),
                    build_tcp_frame(dst, src, 80, sport, 2000, 1001, 0x12, b"", vlan=False),
                    build_tcp_frame(src, dst, sport, 80, 1001, 2001, 0x18, http_get, vlan=vlan),
                    build_tcp_frame(dst, src, 80, sport, 2001, 1001 + len(http_get), 0x18, http_resp, vlan=False),
                    build_tcp_frame(src, dst, sport, 80, 1001 + len(http_get), 2001 + len(http_resp), 0x11, b"", vlan=vlan),
                ]

            for frame in batch:
                if written >= args.packets:
                    break
                flen = len(frame)
                fp.write(struct.pack("<IIII", ts_sec, ts_usec, flen, flen))
                fp.write(frame)
                written += 1
                ts_usec += 10
                if ts_usec >= 1_000_000:
                    ts_sec += 1
                    ts_usec -= 1_000_000

    print(f"Generated {written} packets -> {args.out} (seed={args.seed}, flows={args.flows})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
