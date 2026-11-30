# NetGuard-DPI

High-performance Linux C++17 multi-threaded Deep Packet Inspection (DPI) and traffic anomaly detection engine, built on top of [PcapPlusPlus](https://github.com/seladb/PcapPlusPlus) and [nDPI](https://github.com/ntop/nDPI).

## Roadmap

- **M1 (Current)**: Reproducible Ubuntu C++17 Docker toolchain, zero-heap-alloc `PacketView`, direction-invariant symmetric 5-tuple hashing (`FlowKey`), offline PCAP/PCAPNG decoding (Ethernet/802.1Q VLAN/IPv4/Fragment/TCP/UDP/ICMP), throughput metrics, and GoogleTest + ASAN/UBSAN suite.
- **M2**: Symmetric-hash multi-threaded packet dispatcher, per-worker lock-free sharded flow table, timing-wheel/LRU idle expiration, and HashDoS/SYN-Flood memory bounds.
- **M3**: `nDPI` application-layer identification (TLS SNI / DNS / HTTP), TCP state-machine detectors (SYN Flood, port scan, DNS tunnel heuristics), and SPSC ring-buffer async alert deduplication.
- **M4**: Fixed-block object pool replacing hot-path heap allocations, cache-line alignment, `perf` flamegraph profiling, `tcpreplay` benchmark report, and RK3588 ARM64 Linux deployment.
- **M5 (Optional)**: Lightweight eBPF/XDP blocklist fast-drop or lock-free rule hot-reload.

## Build & Test (Docker Ubuntu 24.04)

```bash
docker build -f docker/Dockerfile.dev -t netguard-dpi-dev .
docker run --rm -v "$PWD:/workspace" netguard-dpi-dev bash -c "
  cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DNETGUARD_ENABLE_ASAN=ON &&
  cmake --build build --parallel &&
  ctest --test-dir build --output-on-failure
"
```

## CLI Usage

```bash
./build/netguard_dpi --pcap sample.pcap --sample 5
```
