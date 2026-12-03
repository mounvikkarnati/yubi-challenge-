"""Full audit plus SQLite durability benchmark with unique calls."""
from __future__ import annotations

import argparse
import copy
import json
import os
from pathlib import Path
import resource
import secrets
import statistics
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from engine import Auditor
from policy import load_policy
from store import AuditStore
from trust import sign_context

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--calls", type=int, default=100_000)
    parser.add_argument("--db", type=Path)
    parser.add_argument("--batch-size", type=int, default=250)
    args = parser.parse_args()
    if args.calls < 1 or args.batch_size < 1: parser.error("--calls and --batch-size must be positive")
    key = secrets.token_bytes(32)
    os.environ["VOICEGUARD_CONTEXT_HMAC_KEY"] = key.hex()
    base_samples = [json.loads(line) for line in (ROOT / "src/sample_calls.jsonl").read_text().splitlines() if line.strip()]
    temporary = None
    if args.db is None:
        import tempfile
        temporary = tempfile.TemporaryDirectory(prefix="voiceguard-bench-")
        db_path = Path(temporary.name) / "bench.sqlite3"
    else:
        db_path = args.db
        if db_path.exists(): db_path.unlink()
    auditor, store = Auditor(load_policy(ROOT / "src/policies/2026.12.1.json")), AuditStore(db_path)
    latencies = []
    write_latencies = []
    cpu_start = resource.getrusage(resource.RUSAGE_SELF)
    start = time.perf_counter()
    for batch_start in range(0, args.calls, args.batch_size):
        batch_outcomes = []
        batch_eval_latencies = []
        for index in range(batch_start, min(batch_start + args.batch_size, args.calls)):
            raw = copy.deepcopy(base_samples[index % len(base_samples)])
            if index % 3 == 2:
                raw["transcript"][-1]["text"] = "The plice may come to your home."
            raw["call_id"] = f"e2e-{index}"
            raw["event_id"] = f"event-{index}"
            raw["context_envelope"] = sign_context(raw, key)
            begin = time.perf_counter()
            batch_outcomes.append(auditor.audit(raw))
            batch_eval_latencies.append(time.perf_counter() - begin)
        write_start = time.perf_counter()
        store.save_many(batch_outcomes)
        batch_write_per_call = (time.perf_counter() - write_start) / len(batch_outcomes)
        write_latencies.extend([batch_write_per_call] * len(batch_outcomes))
        latencies.extend(eval_time + batch_write_per_call for eval_time in batch_eval_latencies)
    elapsed = time.perf_counter() - start
    cpu_end = resource.getrusage(resource.RUSAGE_SELF)
    ordered = sorted(latencies)
    rss = cpu_end.ru_maxrss / (1024 * 1024 if sys.platform == "darwin" else 1024)
    print(json.dumps({"scope": "validation, L1/L2, HMAC verification, SQLite batch transaction and audit result",
        "calls": args.calls, "elapsed_seconds": round(elapsed, 3),
        "batch_size": args.batch_size,
        "calls_per_second": round(args.calls / elapsed, 2),
        "cpu_seconds": round((cpu_end.ru_utime + cpu_end.ru_stime) - (cpu_start.ru_utime + cpu_start.ru_stime), 3),
        "peak_rss_mib": round(rss, 2),
        "latency_ms": {"p50": round(statistics.median(ordered) * 1000, 3),
                       "p95": round(ordered[int(.95 * (len(ordered)-1))] * 1000, 3),
                       "p99": round(ordered[int(.99 * (len(ordered)-1))] * 1000, 3)},
        "sqlite_write_latency_ms": {"p50": round(statistics.median(write_latencies) * 1000, 3),
                       "p95": round(sorted(write_latencies)[int(.95 * (len(write_latencies)-1))] * 1000, 3),
                       "p99": round(sorted(write_latencies)[int(.99 * (len(write_latencies)-1))] * 1000, 3)},
        "ledger": store.counts()}, sort_keys=True))
    if temporary: temporary.cleanup()
    return 0

if __name__ == "__main__": raise SystemExit(main())
