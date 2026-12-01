# NetGuard-DPI

High-performance Linux C++17 multi-threaded Deep Packet Inspection (DPI) and traffic anomaly detection engine, built on top of [PcapPlusPlus v24.09](https://github.com/seladb/PcapPlusPlus) and pinned [nDPI 4.14](https://github.com/ntop/nDPI), targeting x86_64 Linux with **ARM64 (`aarch64`) cross-compilation & weak-memory verification**.

## Milestones

- **M1 (Done)**: Ubuntu 24.04 C++17 Docker toolchain, zero-heap-alloc `PacketView`, direction-invariant symmetric 5-tuple hashing (`FlowKey`), offline PCAP/PCAPNG decoding, and GoogleTest + ASAN/UBSAN suite.
- **M2 (Done)**: Multi-threaded symmetric-hash dispatcher (`DpiEngine`), bounded POD `PacketSlot` pool per worker, cache-line-aligned `acquire/release` SPSC rings, single-thread-owned sharded `FlowTable` (zero shared writes, zero ABA), process-seeded SipHash-2-4, separate fixed-capacity pools + per-prefix caps, injected monotonic clock + intrusive O(1) timing wheel + TCP `TIME_WAIT`.
- **M2.5 (Done)**: Zero-heap-alloc offset L2/L3/L4 parser (Ethernet / 802.1Q / QinQ / MPLS / PPPoE), pre-dispatch IPv4/IPv6 `FragReassembler` (4 hard caps, IPv4 first-wins overlap drop, IPv6 RFC 5722 full drop, tiny first fragment protection), ICMP error inner 5-tuple lookup-only routing, ascending early-stop timing wheel, and Reader-published monotonic clock for idle-shard aging.
- **M3 + Hardening (Done)**:
  - **Per-Worker Pinned `nDPI 4.14` (`NdpiModule`)**: exclusive finalized module per worker, explicit `in_pkt_dir` (C2S/S2C) via `ndpi_flow_input_info`, lazy allocation ONLY on payload-bearing flows (0 allocation on spoofed `Embryonic` SYN floods), short-lived TCP `FIN`-piggybacked & half-close `TimeWait` classification, immediate `ndpi_free_flow()` upon classification + unified `unlink_and_release()` fallback.
  - **Hardened `AnomalyDetector` & `AlertAggregator`**: pre-allocated open-addressing `FixedHashTable` with bounded O(1) clock-hand eviction (zero hot-path `new`), aggregator overflow folding into shard-level key `0` shielding the SPSC queue under spoofed-prefix floods, pool-full victim separation, SYN retransmit dedup, true IPv6 `/48` prefix + 16-byte IPv6 JSONL output, DNS entropy-gated detection + 23-byte sliced-subdomain cumulative tracking + `QR=1` TXT/NULL/CNAME response inspection + segmented TCP DNS reassembly, vertical + horizontal port/host sweep detection with 1-hit priority eviction + FIN/NULL/XMAS stealth scans.
- **M4 (Done)**:
  - Per-worker zero-alloc `LatencyHistogram` (P50 / P95 / P99 / Max microseconds) + strict processed-only `engine_pps` / `engine_gbps` / `drop_rate_pct` + `--summary-json` output.
  - Production false-positive controls: `--dns-allowlist` (CDN/enterprise suffix allowlist) & `--syn-trusted-net` (NAT egress `/24` policy).
  - Hardened flow-table edge cases: bounded monotonic forward-clock jump guard (prevents future-timestamp wheel poisoning), immediate pool release on Established `RST` (no 10s `TimeWait` bloat), and deferred embryonic promotion retry after pool recovery.
  - Reproducible M4 toolkit: `scripts/generate_synth_pcap.py` (1M-packet synthetic PCAP), `scripts/run_bench_matrix.sh` (1/2/4/8 workers × nDPI on/off × cold/warm page cache + RSS), `scripts/eval_recall_fpr.py` (idempotent Recall/FPR/Precision JSON+CSV evaluator), `scripts/profile_perf.sh` (`perf` FlameGraph & `perf c2c`).
  - **ARM64 (`aarch64`) Cross-Verification**: `cmake/toolchain-aarch64-linux-gnu.cmake` + standalone `tests/spsc_arm64_stress.cpp` verified in CI Job 3 (`aarch64-linux-gnu-g++ -static` + `qemu-aarch64`, 500k messages zero tearing/reordering).

## Build & Test (Docker Ubuntu 24.04)

```bash
docker build -f docker/Dockerfile.dev -t netguard-dpi-dev .

# ASAN + UBSAN
docker run --rm -v "$PWD:/workspace" netguard-dpi-dev bash -c "
  cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DNETGUARD_ENABLE_ASAN=ON &&
  cmake --build build --parallel &&
  ctest --test-dir build --output-on-failure -V
"

# ThreadSanitizer
docker run --rm -v "$PWD:/workspace" netguard-dpi-dev bash -c "
  cmake -S . -B build-tsan -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DNETGUARD_ENABLE_TSAN=ON &&
  cmake --build build-tsan --parallel &&
  ctest --test-dir build-tsan --output-on-failure -V
"
```

## CLI Usage & M4 Benchmarking

```bash
# Release build for quantitative M4 benchmarks (do NOT benchmark ASAN builds)
cmake -S . -B build-release -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-release --parallel

# Run multi-worker DPI with allowlists, async JSONL alerts, and machine-readable summary JSON
./build-release/netguard_dpi \
  --pcap sample.pcap \
  --workers 4 \
  --dns-allowlist configs/dns_allowlist.example.txt \
  --syn-trusted-net configs/syn_trusted_net.example.txt \
  --alert-jsonl alerts.jsonl \
  --summary-json summary.json

# Run full 1/2/4/8-worker x (nDPI off/on) x (cold/warm) benchmark matrix
bash scripts/run_bench_matrix.sh ./build-release/netguard_dpi /tmp/synth_1m.pcap ./bench_results

# Evaluate Recall / FPR against ground-truth CSV
python3 scripts/eval_recall_fpr.py \
  --dataset CIC-Bell-DNS-EXF-2021 \
  --pcap dns-exf-2021.pcap \
  --alerts-jsonl alerts.jsonl \
  --ground-truth-csv gt.csv \
  --summary-json summary.json

# Cross-compile standalone SPSC weak-memory stress binary for ARM64 (aarch64) & run under QEMU
aarch64-linux-gnu-g++ -std=c++17 -O2 -pthread -static -Iinclude \
  tests/spsc_arm64_stress.cpp -o netguard_spsc_arm64_stress
qemu-aarch64 ./netguard_spsc_arm64_stress --rounds 10 --items 200000
```
