#!/usr/bin/env python3
"""Print two result files side by side: compare.py before.jsonl after.jsonl"""
import json
import sys

KEYS = {
    "internal": ["queries", "connections", "total_ms", "bytes"],
    "http-default-timeout": ["status", "seconds"],
    "http": ["list_median_ms", "cpu_s", "rss_peak_mb", "bytes", "detail_while_busy_ms", "control_center_ms"],
    "http-page": ["median_ms", "bytes", "cpu_ms", "rss_peak_mb"],
    "writes": ["median_ms", "p95_ms"],
    "startup": ["median_ms"],
}


def load(path):
    with open(path, encoding="utf-8") as handle:
        rows = [json.loads(line) for line in handle]
    return {(r["phase"], r["size"], r.get("call", "")): r for r in rows if r["phase"] in KEYS}


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    before, after = load(sys.argv[1]), load(sys.argv[2])
    for key in before:
        phase, size, call = key
        other = after.get(key, {})
        values = "  ".join(f"{name}={before[key].get(name, '-')}->{other.get(name, '-')}" for name in KEYS[phase])
        print(f"{phase:21} {size:>6} {call:14} {values}")


main()
