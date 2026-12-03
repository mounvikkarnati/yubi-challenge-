# VoiceGuard — Problem 4

VoiceGuard is a deterministic, post-call auditor for diarized AI voice-agent transcripts. It produces traceable `PASS`, `VIOLATION`, or `NEEDS_REVIEW` outcomes. It is a challenge implementation of configurable checks, not a statement of Yubi policy or legal advice.

## Run

Requirements: CPython 3.11+ (Docker pins 3.11.11), with no third-party runtime dependencies.

```sh
make run
```

This loads `data/sample_calls.jsonl`, validates each event, evaluates policy `2026.12.1`, persists outcomes to SQLite, and prints a JSON summary. `make test` runs the standard-library invariant suite.

## Architecture

`CLI → schema validation → canonical input hash/idempotency → pinned policy → deterministic L1 rules → monotonic verdict merge → SQLite audit log`

SQLite is a local demo store. A production deployment should use PostgreSQL transactions, tenant-scoped authorization, encrypted transcript storage, restricted retention, and lease-based workers. Redis is not authoritative. The demo does not claim distributed exactly-once delivery, end-to-end 100k/day throughput, or production security certification.

## Invariants

- Accepted inputs always produce a stored verdict; invalid records become `NEEDS_REVIEW`.
- Identical retries are idempotent; call-ID payload conflicts cannot overwrite the accepted record.
- A critical L1 violation cannot be merged into `PASS`.
- Metadata cannot establish consent, contact eligibility, or identity verification.
- Findings cite transcript turns and redact detected sensitive values.
- Tenant identity scopes all stored call lookups.
- A call pins one canonical policy hash for its evaluation.

## Layout

- `src/voiceguard/`: schemas, policy loader, rule engine, persistence, CLI.
- `policies/`: versioned JSON challenge rules.
- `data/`: synthetic fixtures only.
- `tests/`: deterministic invariant and edge-case tests.
- `SUBMISSION.md`: challenge report with candidate details and measured results; the frozen target SHA is inserted at handoff.

A measured serial L1 benchmark is reported in `SUBMISSION.md`; it excludes persistence and concurrency. No end-to-end scale claim is made, and no external L2/L3 evaluator is enabled by default.

## Generate synthetic data and measure L1

```sh
python3 tools/generate_dataset.py --train-count 1000 --dev-count 250 --heldout-count 250 --seed 20261203
python3 benchmarks/benchmark.py --input data/heldout.jsonl --labels data/labels/heldout.labels.jsonl --calls 250
```

The generator uses separate seeds and held-out wording templates. The serial benchmark measures in-process L1 evaluation only. `make burst` schedules concurrent L1 calls at 23 and 60 arrivals/second and reports queue delay; both tools exclude database writes and network I/O. Neither validates end-to-end production capacity. Keep generated data and benchmark output with machine/runtime details when making a performance claim.

## Input trust boundary and limitations

The JSONL is assumed to come from an authenticated internal adapter that supplies contact, consent, verification, loan, and offer context. This repository does not implement authentication for that adapter; the trusted source allowlists are not cryptographic signatures. Transcript heuristics cover English and a small romanized-Hindi phrase set. See [DECISIONS.md](docs/DECISIONS.md) and [THREAT_MODEL.md](docs/THREAT_MODEL.md) before treating the demo as a production control.

