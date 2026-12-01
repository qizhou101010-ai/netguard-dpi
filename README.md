# NetGuard-DPI

High-performance Linux C++17 multi-threaded Deep Packet Inspection (DPI) and traffic anomaly detection engine, built on top of [PcapPlusPlus v24.09](https://github.com/seladb/PcapPlusPlus) and pinned [nDPI 4.14](https://github.com/ntop/nDPI).

## Roadmap

- **M1 (Done)**: Reproducible Ubuntu 24.04 C++17 Docker toolchain, zero-heap-alloc `PacketView`, direction-invariant symmetric 5-tuple hashing (`FlowKey`), offline PCAP/PCAPNG decoding, throughput metrics, and GoogleTest + ASAN/UBSAN suite.
- **M2 (Done)**: Multi-threaded symmetric-hash dispatcher (`DpiEngine`), bounded POD `PacketSlot` pool per worker, cache-line-aligned `acquire/release` SPSC rings (x86 + ARM64 weak memory model safe), single-thread-owned sharded `FlowTable` (zero shared writes, zero ABA), process-seeded SipHash-2-4 (HashDoS defense), separate fixed-capacity pools + per-`/24` caps, injected monotonic clock + intrusive O(1) timing wheel + TCP `TIME_WAIT`, verified under dual CI (ASAN+UBSAN & ThreadSanitizer).
- **M2.5 (Done)**:
  - **Zero-heap-alloc offset L2/L3/L4 decoder** (`packet_parser`): strips stacked Ethernet / 802.1Q / QinQ / MPLS / PPPoE without constructing `pcpp::Packet` on the hot path, writes directly into acquired `PacketSlot` copying only `copy_len` bytes.
  - **Pre-dispatch IPv4/IPv6 `FragReassembler`**: separate `(addr_family, src, dst, proto, frag_id)` SipHash key space, 4 configurable hard caps (per-key frags/bytes, pending entries, 2s timeout), IPv4 overlapping fragment drop (first-wins) & IPv6 RFC 5722 full-datagram discard, tiny first fragment protection, unified `unlink_and_release()` cleanup.
  - **ICMP Error Inner 5-Tuple Routing & Idle-Shard Aging**: ICMPv4/v6 error messages route by inner 5-tuple (lookup-only, zero creation); Reader publishes monotonic clock (`release`) so skewed/quiet workers (`acquire` + `work_queue.empty()`) still expire idle flows cleanly.
- **M3 (Current)**:
  - **Per-Worker Pinned `nDPI 4.14` (`NdpiModule`)**: each worker owns an exclusive finalized `ndpi_detection_module_struct` (zero shared hot-path access, cold-path init/exit mutex-serialized for TSan).
  - **Lazy Zero-Waste Lifecycle**: `ndpi_flow_struct` is allocated via `ndpi_flow_malloc(ndpi_detection_get_sizeof_ndpi_flow_struct())` ONLY on payload-bearing `Established` / `UdpActive` flows (zero nDPI allocation on spoofed `Embryonic` SYN floods), freed strictly in the single unified `FlowTable::unlink_and_release()` path via `ndpi_free_flow()`, with `FlowTable` destroyed strictly before `NdpiModule`.
  - **<= 16-Packet Fast Path & Metadata Extraction**: passes exact L3 pointer + clamped L3 length + millisecond timestamp; copies TLS SNI, DNS QNAME, and HTTP Host into fixed-size `FlowEntry` arrays; stops feeding nDPI once extra dissection completes, nDPI gives up, or 16 packets are reached.
  - **Anomaly Detection Rules (`AnomalyDetector`)**: per-`/24` & distributed shard SYN Flood detection, lossless full-QNAME DNS tunneling / Shannon entropy detection (immune to nDPI's 79-byte `host_server_name` cap and compression-pointer loops), and per-source TCP SYN distinct-port scan detection.
  - **Producer-Side Sliding-Window Aggregation & Async SPSC Sink (`AlertAggregator` + `AlertSink`)**: aggregates raw alerts inside each worker by `(rule_id, peer /24)` into Edge Triggers and Periodic Summaries BEFORE pushing POD `AlertEvent`s to per-worker `SpscQueue<AlertEvent>` queues; drops non-blocking on overflow (`dropped_alerts`) without stalling workers; single decoupled `AlertSink` thread drains all queues to JSONL without ever touching `FlowTable`.
- **M4 (Next)**: `perf` flamegraph profiling, public dataset benchmarks (`CIC-DDoS2019` 200MB slice & `CIC-Bell-DNS-EXF-2021` 270.8MB, cold vs. warm page cache), and RK3588 ARM64 cross-verification of SPSC weak memory ordering.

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
# M3 multi-worker DPI + nDPI 4.14 + anomaly detection + async JSONL alert sink
./build/netguard_dpi --pcap sample.pcap --workers 4 --slots 512 --alert-jsonl alerts.jsonl

# Disable nDPI for pure L2-L4 baseline comparison
./build/netguard_dpi --pcap sample.pcap --workers 4 --no-ndpi

# Single-thread diagnostic packet dump
./build/netguard_dpi --pcap sample.pcap --sample 5
```
