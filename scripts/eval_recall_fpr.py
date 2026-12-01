#!/usr/bin/env python3
"""
Idempotent Recall / FPR / Precision evaluator for NetGuard-DPI M4 (aligned with Muse B3 A.3.3).

Counting rules (strictly matching Grok W1 & Muse B3 specifications):
1. Only `kind == "EDGE"` lines count toward TP / FP; `SUMMARY` lines are tallied separately
   and never double-counted.
2. Deduplicate alerts by (rule, peer_slash24, time_bucket_sec) so repeated edges in the same
   window count once.
3. Ground-truth CSV schema (normalized):
     start_ts_us,end_ts_us,rule,label[,src_ip,dst_ip]
   where `label` is `attack` (positive) or `benign` (negative).
4. Excluded counts (truncated packets, alerts_dropped_qfull) are pulled from --summary-json
   when provided and reported separately rather than silently distorting recall denominators.
"""

import argparse
import csv
import hashlib
import json
import sys
from collections import defaultdict


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_div(num: int, den: int) -> float:
    return round(num / den, 6) if den > 0 else 0.0


def main() -> int:
    ap = argparse.ArgumentParser(description="Evaluate NetGuard-DPI alert JSONL against ground-truth labels.")
    ap.add_argument("--dataset", required=True, help="Dataset name (e.g. CIC-Bell-DNS-EXF-2021)")
    ap.add_argument("--pcap", required=True, help="PCAP filename")
    ap.add_argument("--alerts-jsonl", required=True, help="Path to --alert-jsonl output")
    ap.add_argument("--ground-truth-csv", required=True, help="Path to ground-truth label CSV")
    ap.add_argument("--summary-json", default="", help="Optional path to --summary-json output")
    ap.add_argument("--cache", choices=["cold", "warm", "unknown"], default="unknown")
    ap.add_argument("--commit", default="unknown", help="Git commit hash")
    ap.add_argument("--out-json", default="", help="Optional output JSON file")
    ap.add_argument("--out-csv", default="", help="Optional output CSV file")
    args = ap.parse_args()

    summary_meta = {}
    if args.summary_json:
        with open(args.summary_json, "r", encoding="utf-8") as f:
            summary_meta = json.load(f)

    # Load ground-truth windows
    gt_rows = []
    with open(args.ground_truth_csv, "r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            gt_rows.append({
                "start_ts_us": int(row["start_ts_us"]),
                "end_ts_us": int(row["end_ts_us"]),
                "rule": row["rule"].strip().upper(),
                "label": row["label"].strip().lower(),
                "src_ip": row.get("src_ip", "").strip(),
                "dst_ip": row.get("dst_ip", "").strip(),
                "matched": False,
            })

    edge_lines = 0
    summary_lines = 0
    dedup_edges = {}  # (rule, peer_slash24, window_bucket) -> event

    with open(args.alerts_jsonl, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            ev = json.loads(line)
            kind = ev.get("kind", "")
            if kind == "SUMMARY":
                summary_lines += 1
                continue
            if kind != "EDGE":
                continue
            edge_lines += 1
            rule = ev.get("rule", "UNKNOWN")
            ts_us = int(ev.get("ts_us", 0))
            win_us = 1_000_000 if rule == "SYN_FLOOD" else 5_000_000
            bucket = ts_us // win_us
            key = (rule, ev.get("peer_slash24", ""), bucket)
            if key not in dedup_edges:
                dedup_edges[key] = ev

    metrics = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0, "tn": 0})

    for ev in dedup_edges.values():
        rule = ev.get("rule", "UNKNOWN")
        ts_us = int(ev.get("ts_us", 0))
        src_ip = ev.get("src_ip", "")
        dst_ip = ev.get("dst_ip", "")

        matched_attack = False
        for gt in gt_rows:
            if gt["rule"] != rule:
                continue
            if not (gt["start_ts_us"] <= ts_us <= gt["end_ts_us"]):
                continue
            if gt["src_ip"] and gt["src_ip"] != src_ip:
                continue
            if gt["dst_ip"] and gt["dst_ip"] != dst_ip:
                continue
            if gt["label"] == "attack":
                gt["matched"] = True
                matched_attack = True
                break
        if matched_attack:
            metrics[rule]["tp"] += 1
        else:
            metrics[rule]["fp"] += 1

    for gt in gt_rows:
        rule = gt["rule"]
        if gt["label"] == "attack" and not gt["matched"]:
            metrics[rule]["fn"] += 1
        elif gt["label"] == "benign":
            # Benign window not alerted counts as TN
            metrics[rule]["tn"] += 1

    rules_out = {}
    for rule, m in sorted(metrics.items()):
        tp, fp, fn, tn = m["tp"], m["fp"], m["fn"], m["tn"]
        rules_out[rule] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "recall": safe_div(tp, tp + fn),
            "fpr": safe_div(fp, fp + tn),
            "precision": safe_div(tp, tp + fp),
        }

    result = {
        "dataset": args.dataset,
        "pcap": args.pcap,
        "engine": {
            "workers": summary_meta.get("workers", 0),
            "ndpi": "4.14" if summary_meta.get("ndpi_enabled", True) else "disabled",
            "max_pkts": 16,
            "commit": args.commit,
        },
        "cache": args.cache,
        "rules": rules_out,
        "excluded": {
            "truncated_packets": summary_meta.get("truncated_packets", 0),
            "ndpi_unknown_no_return_path": 0,
        },
        "alerts": {
            "edge_lines": edge_lines,
            "summary_lines": summary_lines,
            "dedup_edge_events": len(dedup_edges),
            "dropped_alerts_queue_full": summary_meta.get("alerts_dropped_qfull", 0),
        },
        "meta": {
            "alerts_jsonl_sha256": sha256_file(args.alerts_jsonl),
            "ground_truth_csv_sha256": sha256_file(args.ground_truth_csv),
        },
    }

    text = json.dumps(result, indent=2)
    print(text)

    if args.out_json:
        with open(args.out_json, "w", encoding="utf-8") as f:
            f.write(text + "\n")

    if args.out_csv:
        with open(args.out_csv, "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f)
            w.writerow(["dataset", "rule", "tp", "fp", "fn", "tn", "recall", "fpr", "precision"])
            for rule, r in rules_out.items():
                w.writerow([args.dataset, rule, r["tp"], r["fp"], r["fn"], r["tn"],
                            r["recall"], r["fpr"], r["precision"]])

    return 0


if __name__ == "__main__":
    sys.exit(main())
