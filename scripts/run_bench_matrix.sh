#!/usr/bin/env bash
# M4 Automated Benchmark Matrix Runner (aligned with Grok W1 Q8 & Muse B3 A.2).
# Measures 1/2/4/8 workers x (--no-ndpi vs nDPI 4.14) x (cold vs warm page cache)
# using Release build and /usr/bin/time -v for peak RSS.
set -euo pipefail

BIN="${1:-./build-release/netguard_dpi}"
PCAP="${2:-/tmp/synth_1m.pcap}"
OUT_DIR="${3:-./bench_results}"
WORKERS_LIST="${WORKERS_LIST:-1 2 4 8}"
SLOTS="${SLOTS:-4096}"
LATENCY_STRIDE="${LATENCY_STRIDE:-16}"

if [[ ! -x "$BIN" ]]; then
  echo "ERROR: Engine binary not found or not executable: $BIN" >&2
  echo "Build Release first: cmake -S . -B build-release -G Ninja -DCMAKE_BUILD_TYPE=Release && cmake --build build-release --parallel" >&2
  exit 1
fi

if [[ ! -f "$PCAP" ]]; then
  echo "Synthetic PCAP not found at $PCAP; generating 1,000,000 packets..."
  python3 scripts/generate_synth_pcap.py --out "$PCAP" --packets 1000000
fi

mkdir -p "$OUT_DIR"
CSV="$OUT_DIR/matrix.csv"
echo "workers,ndpi,cache,packets,processed,read_pps,engine_pps,engine_gbps,drop_rate,p50_us,p95_us,p99_us,max_us,max_rss_kb,alerts_drop" > "$CSV"

run_one() {
  local workers="$1"
  local ndpi_mode="$2"
  local cache_mode="$3"

  local extra_flags=()
  if [[ "$ndpi_mode" == "off" ]]; then
    extra_flags+=("--no-ndpi")
  fi

  local actual_cache_mode="$cache_mode"
  if [[ "$cache_mode" == "cold" ]]; then
    if [[ "$(id -u)" -eq 0 ]] && [[ -w /proc/sys/vm/drop_caches ]]; then
      sync
      echo 3 > /proc/sys/vm/drop_caches
    else
      echo "[WARN] Not root or no /proc/sys/vm/drop_caches access; labeling cache as unpurged_cold" >&2
      actual_cache_mode="unpurged_cold"
    fi
  fi

  local tag="w${workers}_ndpi-${ndpi_mode}_${actual_cache_mode}"
  local sjson="$OUT_DIR/${tag}.json"
  local tlog="$OUT_DIR/${tag}.time"

  /usr/bin/time -v "$BIN" \
    --pcap "$PCAP" \
    --workers "$workers" \
    --slots "$SLOTS" \
    --latency-stride "$LATENCY_STRIDE" \
    --summary-json "$sjson" \
    "${extra_flags[@]}" >/dev/null 2>"$tlog"

  local rss_kb
  rss_kb="$(awk -F': ' '/Maximum resident set size/ {print $2}' "$tlog" | tr -d ' ')"
  rss_kb="${rss_kb:-0}"

  python3 - "$sjson" "$workers" "$ndpi_mode" "$actual_cache_mode" "$rss_kb" >> "$CSV" <<'PY'
import json, sys
sjson, w, ndpi, cache, rss = sys.argv[1:6]
d = json.load(open(sjson))
pkts = d["total_read_packets"]
drop_rate = (d["total_dropped"] / pkts) if pkts else 0.0
print(f"{w},{ndpi},{cache},{pkts},{d['total_processed']},{d['read_pps']:.2f},{d['engine_pps']:.2f},{d['engine_gbps']:.4f},"
      f"{drop_rate:.6f},{d['latency_p50_us']},{d['latency_p95_us']},{d['latency_p99_us']},"
      f"{d['latency_max_us']},{rss},{d['alerts_dropped_qfull']}")
PY
}

for w in $WORKERS_LIST; do
  for ndpi in off on; do
    run_one "$w" "$ndpi" cold
    run_one "$w" "$ndpi" warm
  done
done

echo "=== Benchmark Matrix Completed: $CSV ==="
column -t -s',' "$CSV" || cat "$CSV"
