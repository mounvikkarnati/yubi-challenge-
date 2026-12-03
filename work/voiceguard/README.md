# VoiceGuard — Problem 4

VoiceGuard is a deterministic, post-call auditor for diarized AI voice-agent transcripts. It produces traceable `PASS`, `VIOLATION`, or `NEEDS_REVIEW` outcomes. It is a challenge implementation of configurable checks, not a statement of Yubi policy or legal advice.

## Run

Requirements: CPython 3.11.11 (pinned in `Dockerfile`), with no third-party runtime dependencies.

```sh
make run
```

This loads `data/sample_calls.jsonl`, validates each event, evaluates policy `2026.12.1`, persists outcomes to SQLite, and prints a JSON summary. `make test` runs the standard-library invariant suite.

## Architecture

`CLI → schema validation → canonical input hash/idempotency → pinned policy → deterministic L1 rules → monotonic verdict merge → SQLite audit log`

SQLite is a local demo store. A production deployment should use PostgreSQL transactions, tenant-scoped authorization, encrypted transcript storage, restricted retention, and lease-based workers. Redis is not authoritative. The demo does not claim distributed exactly-once delivery, 100k/day throughput, or production security certification.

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
- `SUBMISSION.md`: challenge report template; candidate and repository metadata must be filled in before submission.

Scale targets and measured benchmark results are intentionally not claimed until benchmarked on a named machine and dataset. No external L2/L3 evaluator is enabled by default.
