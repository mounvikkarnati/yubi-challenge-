# VoiceGuard — Problem 4

VoiceGuard is a deterministic post-call safety auditor for diarized AI voice-agent transcripts. Each accepted event produces `PASS`, `VIOLATION`, or `NEEDS_REVIEW`. It is a challenge implementation, not a statement of Yubi policy or legal advice.

## Run

Requirements: CPython 3.11–3.13. The runtime has no third-party dependencies; Docker pins CPython 3.11.11. The optional property-testing dependency is exactly pinned in `requirements-dev.txt`.

```sh
make run
```

The demo signs its synthetic context with a temporary process-local key and writes to a fresh temporary SQLite database. It prints the two example outcomes and an aggregate report. `make test` runs the invariant suite.

## Architecture

`CLI → schema validation → HMAC context verification → language coverage gate → deterministic L1 + conservative pure-Python L2 → monotonic verdict → policy-aware SQLite audit revisions`

The L2 scorer only sends uncertain high-risk text to review. It cannot approve a call. Same tenant, call, input, and policy is idempotent; a new policy creates a revision; a changed input conflicts. Aggregate output reports per-rule violation rate, verdicts by agent version, and open review count.

SQLite is a local demo store. [PRODUCTION_ARCHITECTURE.md](docs/PRODUCTION_ARCHITECTURE.md) describes a PostgreSQL, Kafka, worker, and outbox deployment. The current repository does not claim distributed exactly-once processing or production capacity.

## Trusted context and language coverage

Privileged fields (contact limits, DNC, consent, verification events, ground truth, and authorized offers) require an HMAC-SHA256 envelope bound to tenant ID, call ID, event ID, timestamp, nonce, and those fields. Configure `VOICEGUARD_CONTEXT_HMAC_KEY` with a hex-encoded key of at least 32 bytes and set `VOICEGUARD_CONTEXT_KEY_ID` when using a non-default key identifier. Do not store the key in this repository. Missing, invalid, or expired signatures route to review.

Coverage includes English, romanized Hindi, selected Devanagari Hindi phrases, and a small Telugu lexicon. Unsupported languages, scripts, or unsupported text in a partially covered language route to review. Deterministic findings identify a rule match and leave calibrated confidence null.

## Data and measurements

`tools/generate_dataset.py` creates seeded train, dev, and held-out synthetic data with per-rule labels. The seed in this README and `SUBMISSION.md` is `20261203`. Hand-written adversarial cases and labels are in `tests/fixtures/`.

```sh
python3 tools/generate_dataset.py --train-count 1000 --dev-count 250 --heldout-count 250 --seed 20261203
python3 benchmarks/benchmark.py --input data/heldout.jsonl --labels data/labels/heldout.labels.jsonl --calls 250
python3 benchmarks/benchmark.py --input tests/fixtures/adversarial.jsonl --labels tests/fixtures/adversarial.labels.jsonl --calls 4
python3 benchmarks/end_to_end.py --calls 100000
```

The in-process benchmark excludes SQLite writes. The end-to-end benchmark includes validation, HMAC verification, evaluation, and SQLite persistence. The measured 100,000-call run completed in 150.864 s (662.85 calls/s; p50 1.421 ms, p95 1.626 ms, p99 1.907 ms) on macOS 26.6.2 arm64, CPython 3.11.5. Neither includes network or queue transport. The burst benchmark exercises scheduled in-process calls only.
