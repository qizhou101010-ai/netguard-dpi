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

---

## M4 Real-Machine Benchmark Results (Linux x86_64, Release `-O3 -DNDEBUG`)

### Test Environment (Frozen Session Header — Commit `52e4166`)
- **Host / Guest**: `Ubuntu 22.04.5 LTS`, Linux `5.15.0-194-generic x86_64` (VMware Workstation 17 VT-x with virtual PMU `vpmc.enable=TRUE` on 13th Gen Intel Core i7-13650HX, 10 vCPU / 7.8 GiB RAM)
- **Toolchain & Pinned Deps**: `g++ 11.4.0` (`-DCMAKE_BUILD_TYPE=Release`), `PcapPlusPlus v24.09` (`ubuntu-22.04-gcc-11.4.0`), pinned official `nDPI 4.14` (`flow_struct_size = 1176B`)
- **Dataset**: 1,000,000-packet deterministic synthetic PCAP (`scripts/generate_synth_pcap.py --packets 1000000 --seed 20261201`, 86 MB on ext4, `74,108,675` wire bytes, `--slots 4096`, `--latency-stride 16`)
- **Page Cache Control**: Root `sync && echo 3 > /proc/sys/vm/drop_caches` before every `cold` cell; `warm` runs immediately after without dropping caches. Raw artifacts: [matrix.csv](docs/bench/matrix.csv), [env_header.txt](docs/bench/env_header.txt).

### 1. Throughput, Drop Rate, Latency & Peak RSS Matrix (1M Packets)

| Workers | nDPI | Cache | Processed / 1M | `engine_pps` | `engine_gbps` | Drop Rate | P50 (µs) | P99 (µs) | Max (µs) | Peak RSS (MiB) | Alerts Drop |
| ---: | :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | off | cold | 1,000,000 | 2,472,766 | 1.4660 | 0.000% | 0 | 0 | 38 | 25.6 | 0 |
| 1 | off | warm | 999,367 | 4,104,975 | 2.4337 | 0.063% | 0 | 0 | 260 | 25.5 | 0 |
| 1 | on | cold | 988,077 | 2,831,964 | 1.6790 | 1.192% | 0 | 1 | 183 | 38.5 | 0 |
| 1 | on | warm | 976,654 | 3,972,785 | 2.3554 | 2.335% | 0 | 0 | 38 | 38.5 | 0 |
| 2 | off | cold | 1,000,000 | 2,845,460 | 1.6870 | 0.000% | 0 | 0 | 37 | 43.1 | 0 |
| 2 | off | warm | 1,000,000 | 3,926,965 | 2.3282 | 0.000% | 0 | 0 | 26 | 42.6 | 0 |
| 2 | on | cold | 1,000,000 | 2,632,410 | 1.5607 | 0.000% | 0 | 1 | 156 | 66.7 | 0 |
| 2 | on | warm | 971,632 | 3,280,017 | 1.9440 | 2.837% | 0 | 1 | 158 | 66.6 | 0 |
| **4** | **off** | **cold** | **1,000,000** | **2,405,676** | **1.4263** | **0.000%** | **0** | **0** | **67** | **78.1** | **0** |
| **4** | **off** | **warm** | **1,000,000** | **3,520,595** | **2.0873** | **0.000%** | **0** | **0** | **166** | **78.4** | **0** |
| **4** | **on** | **cold** | **1,000,000** | **2,125,118** | **1.2599** | **0.000%** | **0** | **1** | **66** | **122.9** | **0** |
| **4** | **on** | **warm** | **1,000,000** | **2,777,032** | **1.6464** | **0.000%** | **0** | **1** | **170** | **122.8** | **0** |
| 8 | off | cold | 1,000,000 | 2,123,945 | 1.2592 | 0.000% | 0 | 0 | 234 | 148.4 | 0 |
| 8 | off | warm | 1,000,000 | 2,760,595 | 1.6367 | 0.000% | 0 | 0 | 636 | 148.4 | 0 |
| 8 | on | cold | 1,000,000 | 1,670,856 | 0.9906 | 0.000% | 0 | 1 | 1,285 | 235.1 | 0 |
| 8 | on | warm | 1,000,000 | 2,043,137 | 1.2113 | 0.000% | 0 | 1 | 541 | 234.9 | 0 |

> **Scaling & Profiling Interpretation (Authentic `perf` Findings)**:
> - **Eliminating SPSC Queue Drops**: With 1 worker + `nDPI 4.14` enabled, the single Reader outpaces the single Worker (`1.19%–2.33%` SPSC drop); scaling to **4 workers** eliminates all drops (**`0.000%` drop**, `2.78 Mpps` / `1.65 Gbps` warm, `P99 = 1 µs`, `122.8 MiB` RSS for 4 independent fixed pools + 4 `NdpiModule`s).
> - **Why 4→8 Workers Does Not Scale Linearly on Offline Single-Reader 86B PCAP**: Offline capture uses a single `Reader` thread (`PcapFileReaderDevice` + L2–L4 parser + SipHash-2-4), which caps wall-clock throughput around ~3–4 Mpps on 86B packets. Hardware `perf` profiling (`build-perf`, 4 workers, `nDPI` on; see [perf_stat.txt](docs/bench/perf_stat.txt) and [flame-oncpu.svg](docs/bench/flame-oncpu.svg)) measured **`IPC = 2.30`** (`6.17B cycles`, `14.20B instructions`, `22.52%` LLC/cache-miss ratio over `44.39M` refs) and revealed that idle workers spinning against the single Reader spent **`39.39%`** of samples inside `AlertAggregator::flush_expired()` scanning the aggregator table (while actual `FlowTable::on_packet` + `nDPI` consumed only **`8.66%`**). Throttling `flush_expired` to 100ms intervals or adding multi-queue `AF_XDP`/RSS live capture is the next clear production optimization.

### 2. 1,000,000-Packet Sanitizer Hygiene Gate & ARM64 Weak-Memory Proof
- **ASAN + UBSAN (1M packets, 4 workers, `nDPI 4.14` on)**: `1,000,000 / 1,000,000` processed (`0.000%` drop, `2.11s`, `473k pps`), **0 memory leaks, 0 OOB, 0 UB**; unit suite **52/52 PASSED**.
- **ThreadSanitizer (1M packets, 4 workers, `nDPI 4.14` on)**: `1,000,000 / 1,000,000` processed (`0.000%` drop, `6.30s`, `158.6k pps`), **0 data races, 0 deadlocks**; unit suite **52/52 PASSED**.
- **ARM64 (`aarch64`) Weak-Memory Verification (CI Job 3)**: `aarch64-linux-gnu-g++ -static` + `qemu-aarch64`, 500,000 SPSC messages, **0 tearing / 0 reordering** (`7.06 Mmsg/s`).

### 3. Controlled Detection & FP-1 / FP-2 False-Positive Remediation Verification (`--workers 4`)
Evaluated via `scripts/eval_recall_fpr.py` on a deterministic labeled PCAP (`10,390` packets, `68` ground-truth windows covering benign baseline, FP-1 high-entropy CDN subdomains under `.cloudfront.net`/`.akamaihd.net`, FP-2 legitimate office NAT `/24` `203.0.113.0/24` bursting ~90 SYNs/s per shard with full handshakes, DNS long/20B-sliced tunneling, SYN floods, and vertical/horizontal/stealth-FIN port scans; raw outputs: [eval_w4_before.json](docs/bench/eval_w4_before.json), [eval_w4_after.json](docs/bench/eval_w4_after.json)):

| Rule | Baseline TP / FP / FN | Baseline Recall / FPR / Precision | After `--dns-allowlist` + `--syn-trusted-net` | Post-Remediation Recall / FPR / Precision |
| :--- | :---: | :---: | :---: | :---: |
| `DNS_TUNNELING` (FP-1 CDN) | `10 / 8 / 0` | `100.0% / 30.8% / 55.6%` | **`10 / 0 / 0`** | **`100.0% / 0.0% / 100.0%`** |
| `SYN_FLOOD` (FP-2 NAT `/24`) | `6 / 1 / 0` | `100.0% / 5.9% / 85.7%` | **`6 / 0 / 0`** | **`100.0% / 0.0% / 100.0%`** |
| `PORT_SCAN` (V + H + FIN) | `8 / 0 / 0` | `100.0% / 0.0% / 100.0%` | **`8 / 0 / 0`** | **`100.0% / 0.0% / 100.0%`** |

> **Public Dataset Status Note**: During the automated benchmark run, UNB's official dataset host (`http://cicresearch.ca/CICDataset/CICBellEXFDNS2021/` and `CICDDoS2019/`) was unreachable from both direct and proxied paths; in strict accordance with project integrity rules (no unverified third-party mirrors as ground truth), `CIC-DDoS2019` (`PCAP-03-11` 200 MB shard) and `CIC-Bell-DNS-EXF-2021` (270.8 MB) metrics are NOT fabricated and can be evaluated in one command via `scripts/eval_recall_fpr.py` once downloaded through UNB's official form.

### 4. On-CPU Hardware PMU FlameGraph
- Interactive SVG (4 workers, `nDPI 4.14` enabled, 1M packets): [`docs/bench/flame-oncpu.svg`](docs/bench/flame-oncpu.svg)
