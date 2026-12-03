"""Schedule concurrent in-process L1 calls at named arrival rates."""
from __future__ import annotations

import argparse
import copy
from concurrent.futures import ThreadPoolExecutor
import json
import os
import secrets
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from engine import Auditor
from policy import load_policy
from trust import sign_context


def percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int((len(ordered) - 1) * pct))]


def _run_one(auditor: Auditor, record: dict, submitted_at: float) -> tuple[dict, float, float]:
    started_at = time.perf_counter()
    outcome = auditor.audit(record)
    finished_at = time.perf_counter()
    return outcome, started_at - submitted_at, finished_at - started_at


def run_rate(auditor: Auditor, records: list[dict], calls: int, arrival_rate: float, workers: int) -> dict:
    key = secrets.token_bytes(32)
    previous_key = os.environ.get("VOICEGUARD_CONTEXT_HMAC_KEY")
    os.environ["VOICEGUARD_CONTEXT_HMAC_KEY"] = key.hex()
    submitted_at = time.perf_counter()
    futures = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for index in range(calls):
            deadline = submitted_at + index / arrival_rate
            delay = deadline - time.perf_counter()
            if delay > 0:
                time.sleep(delay)
            record = copy.deepcopy(records[index % len(records)])
            record["call_id"] = f"burst-{int(arrival_rate)}-{index}"
            record["event_id"] = f"evt-burst-{int(arrival_rate)}-{index}"
            record["context_envelope"] = sign_context(record, key)
            futures.append(pool.submit(_run_one, auditor, record, time.perf_counter()))
        outcomes = [future.result() for future in futures]
    if previous_key is None:
        os.environ.pop("VOICEGUARD_CONTEXT_HMAC_KEY", None)
    else:
        os.environ["VOICEGUARD_CONTEXT_HMAC_KEY"] = previous_key
    elapsed = time.perf_counter() - submitted_at
    queue_ms = [queue * 1000 for _, queue, _ in outcomes]
    latency_ms = [latency * 1000 for _, _, latency in outcomes]
    verdicts = {status: sum(item[0]["verdict"] == status for item in outcomes)
                for status in ("PASS", "VIOLATION", "NEEDS_REVIEW")}
    return {
        "target_arrival_rate_per_second": arrival_rate,
        "calls": calls,
        "workers": workers,
        "elapsed_seconds": round(elapsed, 4),
        "achieved_completions_per_second": round(calls / elapsed, 2),
        "queue_delay_ms": {"p50": round(statistics.median(queue_ms), 3), "p95": round(percentile(queue_ms, 0.95), 3)},
        "evaluation_latency_ms": {"p50": round(statistics.median(latency_ms), 3), "p95": round(percentile(latency_ms, 0.95), 3)},
        "verdicts": verdicts,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, default=ROOT / "src" / "sample_calls.jsonl")
    parser.add_argument("--calls", type=int, default=100)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--rates", type=float, nargs="+", default=[23.0, 60.0])
    args = parser.parse_args()
    if args.calls < 1 or args.workers < 1 or any(rate <= 0 for rate in args.rates):
        parser.error("calls, workers, and arrival rates must be positive")
    records = [json.loads(line) for line in args.input.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not records:
        parser.error("input dataset is empty")
    auditor = Auditor(load_policy(ROOT / "src" / "policies" / "2026.12.1.json"))
    reports = [run_rate(auditor, records, args.calls, rate, args.workers) for rate in args.rates]
    print(json.dumps({"scope": "scheduled concurrent validation, HMAC, L1/L2; excludes SQLite and network I/O",
                      "machine": __import__("platform").platform(), "python": sys.version.split()[0],
                      "dataset": str(args.input), "dataset_rows": len(records), "results": reports}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
