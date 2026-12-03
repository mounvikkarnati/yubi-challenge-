"""L1 latency and optional labelled evaluation; excludes DB/network throughput."""
from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from voiceguard.engine import Auditor
from voiceguard.policy import load_policy


def percentile(samples: list[float], pct: float) -> float:
    ordered = sorted(samples)
    return ordered[min(len(ordered) - 1, int((len(ordered) - 1) * pct))]


def wilson(successes: int, trials: int) -> list[float] | None:
    if trials == 0:
        return None
    z = 1.96
    p = successes / trials
    den = 1 + z * z / trials
    centre = (p + z * z / (2 * trials)) / den
    half = z * ((p * (1 - p) / trials + z * z / (4 * trials * trials)) ** 0.5) / den
    return [round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)]


def labelled_metrics(predicted: dict[str, set[str]], labels: dict[str, set[str]]) -> dict:
    if not labels:
        return {"available": False, "reason": "no labels supplied"}
    predicted = {call_id: rules for call_id, rules in predicted.items() if call_id in labels}
    rule_ids = sorted(set().union(*labels.values(), *predicted.values()))
    by_rule = {}
    for rule in rule_ids:
        tp = sum(rule in labels.get(call_id, set()) and rule in rules for call_id, rules in predicted.items())
        fp = sum(rule not in labels.get(call_id, set()) and rule in rules for call_id, rules in predicted.items())
        fn = sum(rule in labels.get(call_id, set()) and rule not in rules for call_id, rules in predicted.items())
        tn = len(predicted) - tp - fp - fn
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        by_rule[rule] = {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
                         "precision": round(precision, 4), "precision_wilson_95": wilson(tp, tp + fp),
                         "recall": round(recall, 4), "recall_wilson_95": wilson(tp, tp + fn),
                         "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0,
                         "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else 0.0,
                         "false_negative_rate": round(fn / (fn + tp), 4) if fn + tp else 0.0}
    return {"available": True, "calls_labelled": len(predicted), "by_rule": by_rule}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, default=ROOT / "data" / "sample_calls.jsonl")
    parser.add_argument("--labels", type=Path)
    parser.add_argument("--calls", type=int, default=1000)
    args = parser.parse_args()
    if args.calls < 1:
        parser.error("--calls must be positive")
    records = [json.loads(line) for line in args.input.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not records:
        parser.error("input dataset is empty")
    labels = {}
    if args.labels:
        labels = {row["call_id"]: set(row["rule_ids"]) for row in
                  (json.loads(line) for line in args.labels.read_text(encoding="utf-8").splitlines() if line.strip())}
    auditor = Auditor(load_policy(ROOT / "policies" / "2026.12.1.json"))
    durations, predicted = [], {}
    verdicts = {"PASS": 0, "VIOLATION": 0, "NEEDS_REVIEW": 0}
    review_count = 0
    started = time.perf_counter()
    for index in range(args.calls):
        begin = time.perf_counter()
        outcome = auditor.audit(records[index % len(records)])
        durations.append(time.perf_counter() - begin)
        verdicts[outcome["verdict"]] += 1
        review_count += bool(outcome["verdict"] == "NEEDS_REVIEW")
        predicted[outcome["call_id"]] = {f["rule_id"] for f in outcome["findings"]}
    elapsed = time.perf_counter() - started
    metrics = labelled_metrics(predicted, labels) if labels else {"available": False, "reason": "no labels supplied"}
    print(json.dumps({
        "scope": "serial in-process L1 evaluation only; excludes SQLite writes and I/O",
        "machine": platform.platform(), "python": sys.version.split()[0],
        "dataset": str(args.input), "dataset_rows": len(records), "evaluations": args.calls,
        "elapsed_seconds": round(elapsed, 6), "evaluations_per_second": round(args.calls / elapsed, 2),
        "latency_ms": {"p50": round(statistics.median(durations) * 1000, 3),
                       "p95": round(percentile(durations, 0.95) * 1000, 3),
                       "p99": round(percentile(durations, 0.99) * 1000, 3)},
        "verdicts": verdicts,
        "review_load": round(review_count / args.calls, 4),
        "labels": metrics,
        "workload_scenarios_rps": {"20x": 23, "50x": 60, "status": "target scenarios; not exercised by this serial benchmark"},
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
