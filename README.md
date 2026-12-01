# NetGuard-DPI

High-performance Linux C++17 multi-threaded Deep Packet Inspection (DPI) and traffic anomaly detection engine, built on top of [PcapPlusPlus](https://github.com/seladb/PcapPlusPlus) and [nDPI](https://github.com/ntop/nDPI).

## Roadmap

- **M1 (Done)**: Reproducible Ubuntu 24.04 C++17 Docker toolchain, zero-heap-alloc `PacketView`, direction-invariant symmetric 5-tuple hashing (`FlowKey`), offline PCAP/PCAPNG decoding (Ethernet/802.1Q VLAN/IPv4/Fragment/TCP/UDP/ICMP), throughput metrics, and GoogleTest + ASAN/UBSAN suite.
- **M2 (Done)**: Multi-threaded symmetric-hash dispatcher (`DpiEngine`), bounded POD `PacketSlot` pool per worker, cache-line-aligned `acquire/release` SPSC rings (x86 + ARM64 weak memory model safe), single-thread-owned sharded `FlowTable` (zero shared writes, zero ABA), process-seeded SipHash-2-4 (HashDoS defense), separate fixed-capacity pools + per-`/24` caps, injected monotonic clock + intrusive O(1) timing wheel + TCP `TIME_WAIT`, verified under dual CI (ASAN+UBSAN & ThreadSanitizer).
- **M2.5 (Current)**:
  - **Zero-heap-alloc offset L2/L3/L4 decoder** (`packet_parser`): strips stacked Ethernet / 802.1Q / QinQ / MPLS / PPPoE without constructing `pcpp::Packet` on the hot path, writes directly into acquired `PacketSlot` copying only `copy_len` bytes.
  - **Pre-dispatch IPv4/IPv6 `FragReassembler`**: separate `(addr_family, src, dst, proto, frag_id)` SipHash key space, 4 configurable hard caps (per-key frags/bytes, pending entries, 2s timeout), IPv4 overlapping fragment drop (first-wins) & IPv6 RFC 5722 full-datagram discard, tiny first fragment protection, unified `unlink_and_release()` cleanup.
  - **ICMP Error Inner 5-Tuple Routing**: extracts embedded inner 5-tuple for ICMPv4/v6 error messages so they route to the original flow's worker and perform lookup-only (`icmp_inner_hit` / `icmp_inner_miss`, zero creation).
  - **Hardened `FlowTable` & Idle-Shard Aging (Grok A2 Review)**: isolated `embryonic` / `established` TCP / `udp` / `tunnel` pools; reverse `SYN-ACK` required for promotion; established pool full keeps embryonic intact; ascending-sorted O(1) early-stop timing wheel; Reader publishes monotonic clock (`release`) so skewed/quiet workers (`acquire` + `work_queue.empty()`) still expire idle flows with zero false clock regressions.
  - **Full T01–T16 + A2 Regression Suite**: verified under both ASAN+UBSAN and ThreadSanitizer CI.
- **M3**: Per-worker `nDPI` application-layer identification (TLS SNI / DNS / HTTP, <=16-packet fast path, unified `unlink_and_release` cleanup), TCP/DNS anomaly detectors, and producer-side sliding-window alert deduplication + SPSC async sink.
- **M4**: `perf` flamegraph profiling, public dataset benchmark (`CIC-DDoS2019` / `CIC-Bell-DNS-EXF-2021`), and RK3588 ARM64 cross-verification of SPSC weak memory ordering.

## Build & Test (Docker Ubuntu 24.04)

```bash
docker build -f docker/Dockerfile.dev -t netguard-dpi-dev .
docker run --rm -v "$PWD:/workspace" netguard-dpi-dev bash -c "
  cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DNETGUARD_ENABLE_ASAN=ON &&
  cmake --build build --parallel &&
  ctest --test-dir build --output-on-failure -V
"
```

Run with ThreadSanitizer:

```bash
docker run --rm -v "$PWD:/workspace" netguard-dpi-dev bash -c "
  cmake -S . -B build-tsan -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DNETGUARD_ENABLE_TSAN=ON &&
  cmake --build build-tsan --parallel &&
  ctest --test-dir build-tsan --output-on-failure -V
"
```

## CLI Usage

```bash
# M2.5 multi-worker symmetric-hash + reassembly engine (default 4 workers, 512 slots/worker)
./build/netguard_dpi --pcap sample.pcap --workers 4 --slots 512

# Single-thread diagnostic packet dump
./build/netguard_dpi --pcap sample.pcap --sample 5
```
