# NetGuard-DPI

High-performance Linux C++17 multi-threaded Deep Packet Inspection (DPI) and traffic anomaly detection engine, built on top of [PcapPlusPlus](https://github.com/seladb/PcapPlusPlus) and [nDPI](https://github.com/ntop/nDPI).

## Roadmap

- **M1 (Done)**: Reproducible Ubuntu 24.04 C++17 Docker toolchain, zero-heap-alloc `PacketView`, direction-invariant symmetric 5-tuple hashing (`FlowKey`), offline PCAP/PCAPNG decoding (Ethernet/802.1Q VLAN/IPv4/Fragment/TCP/UDP/ICMP), throughput metrics, and GoogleTest + ASAN/UBSAN suite.
- **M2 (Current)**: Multi-threaded symmetric-hash dispatcher (`DpiEngine`) with stacked 802.1Q/QinQ stripping, bounded POD `PacketSlot` pool per worker, cache-line-aligned `acquire/release` SPSC rings (x86 + ARM64 weak memory model safe), single-thread-owned sharded `FlowTable` (zero shared writes, zero ABA), process-seeded SipHash-2-4 (HashDoS defense), separate fixed-capacity embryonic/established pools + per-`/24` cap (SYN Flood never evicts established flows), injected monotonic clock + intrusive O(1) timing wheel + TCP `TIME_WAIT`, verified under dual CI (ASAN+UBSAN & ThreadSanitizer).
- **M2.5**: IPv4/IPv6 fragment reassembler (overlapping fragment drop, tiny first fragment, strict resource caps) and ICMP error inner 5-tuple lookup.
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
# M2 multi-worker symmetric-hash engine (default 4 workers, 512 slots/worker)
./build/netguard_dpi --pcap sample.pcap --workers 4 --slots 512

# Single-thread diagnostic packet dump
./build/netguard_dpi --pcap sample.pcap --sample 5
```
