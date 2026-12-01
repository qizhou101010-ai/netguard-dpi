#!/usr/bin/env bash
# M4 perf & FlameGraph profiling helper (aligned with Muse B3 A.5).
# Requires Release build with frame pointers:
#   cmake -S . -B build-perf -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
#     -DCMAKE_CXX_FLAGS="-O2 -fno-omit-frame-pointer"
set -euo pipefail

BIN="${1:-./build-perf/netguard_dpi}"
PCAP="${2:-/tmp/synth_1m.pcap}"
OUT_DIR="${3:-./perf_results}"
FLAMEGRAPH_DIR="${FLAMEGRAPH_DIR:-./FlameGraph}"

mkdir -p "$OUT_DIR"

echo "[1/3] Running perf stat (cache misses & IPC)..."
perf stat -e cycles,instructions,cache-references,cache-misses,L1-dcache-load-misses,LLC-load-misses \
  -o "$OUT_DIR/perf_stat.txt" -- \
  "$BIN" --pcap "$PCAP" --workers 4 --latency-stride 64 >/dev/null
cat "$OUT_DIR/perf_stat.txt"

echo "[2/3] Recording on-CPU profile (99 Hz, DWARF call-graph)..."
perf record -F 99 -g --call-graph dwarf -o "$OUT_DIR/perf.data" -- \
  "$BIN" --pcap "$PCAP" --workers 4 --latency-stride 64 >/dev/null

if [[ -x "$FLAMEGRAPH_DIR/stackcollapse-perf.pl" && -x "$FLAMEGRAPH_DIR/flamegraph.pl" ]]; then
  perf script -i "$OUT_DIR/perf.data" \
    | "$FLAMEGRAPH_DIR/stackcollapse-perf.pl" \
    | "$FLAMEGRAPH_DIR/flamegraph.pl" --title "NetGuard-DPI M4 on-CPU (4 workers)" \
    > "$OUT_DIR/flame-oncpu.svg"
  echo "Generated $OUT_DIR/flame-oncpu.svg"
else
  echo "[INFO] Clone FlameGraph to render SVG: git clone --depth 1 https://github.com/brendangregg/FlameGraph.git"
fi

echo "[3/3] Top hotspots (perf report --stdio):"
perf report -i "$OUT_DIR/perf.data" --stdio --percent-limit 1.5 | head -n 45
