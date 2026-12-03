# VoiceGuard — Problem 4

VoiceGuard audits completed, diarized AI voice-agent calls against configurable safety rules. It returns `PASS`, `VIOLATION`, or `NEEDS_REVIEW`. This is a post-call challenge implementation, not legal advice or a statement of Yubi policy.

## Run

The container uses a digest-pinned CPython 3.11.11 image and has no runtime package dependencies. `make run` uses Docker when its daemon is available; otherwise it runs the bundled sample through the local Python demo. The local path requires CPython 3.11–3.13. Hypothesis is an optional test dependency pinned in `tests/requirements-dev.txt`.

```sh
make run
```

This one-line routine signs the bundled synthetic context with a temporary key, validates and audits the sample calls, writes a fresh temporary SQLite ledger, and prints the outcomes and aggregate report. With Docker, it builds and runs the pinned image; the first build may download the base image. Without a Docker daemon, it runs locally using Python's standard library. Both paths take seconds on the sample data.

## Repository layout

The repository root follows the supplied layout, with only the requested `Makefile` added for `make run`:

```text
yubi-challenge-/
├── README.md       # architectural execution flow, and run commands
├── SUBMISSION.md   # Problem definition, Approach, Technical engineering write-up (conforming to the required template)
├── Dockerfile      # Production container definition or pinned lockfile (Cargo.lock / pyproject.toml)
├── Makefile        # requested one-command run wrapper
├── src/            # Modular, enterprise-grade codebase
└── tests/          # Automated suite covering unit, edge-case, and invariant test conditions
```

Policies, schemas, sample data, and architecture notes live under `src/`; tests, adversarial fixtures, generation scripts, and benchmarks live under `tests/`.

## Architecture

`CLI → schema validation → HMAC context verification → language coverage gate → deterministic L1 + conservative L2 review scorer → monotonic verdict merge → policy-aware SQLite audit revisions`

Privileged contact, consent, verification, loan, and offer context requires an HMAC-SHA256 envelope bound to tenant, call, event, timestamp, nonce, key ID, and the context fields. Configure `VOICEGUARD_CONTEXT_HMAC_KEY` with a hex key of at least 32 bytes; use `VOICEGUARD_CONTEXT_KEY_ID` for a non-default key identifier. Keys stay outside the repository. Invalid or replayed context routes to review. Unsupported language, script, or text outside the covered phrase set also routes to review. Deterministic matches use `confidence: null`, not calibrated probabilities.

For offline transcript screening where upstream signatures are unavailable, the CLI has an explicit `--transcript-only-unsigned-context` option. It strips unsigned context fields, skips trust-dependent rules (P02, P04, P07, and P13 context checks), and labels each outcome `TRANSCRIPT_ONLY_UNTRUSTED_CONTEXT`. A PASS in this mode only means no covered transcript-only issue was detected; use the default signed-context mode for full evaluation. A present but invalid signature is never bypassed.

SQLite is a local demo store. `src/docs/PRODUCTION_ARCHITECTURE.md` describes the proposed PostgreSQL, Kafka, worker, and outbox deployment. The current code does not claim distributed exactly-once processing or production capacity.

## Data and benchmarks

`tests/generate_dataset.py` creates seeded train, dev, and synthetic evaluation data with per-rule labels. The base seed is `20261203` (evaluation seed `20261205`); it matches `SUBMISSION.md`. The generated evaluation split shares scenario templates with training and is not an independent blind holdout or evidence of real-world accuracy. Hand-written adversarial cases and labels are in `tests/fixtures/`.

```sh
python3 tests/generate_dataset.py --train-count 1000 --dev-count 250 --heldout-count 250 --seed 20261203
python3 tests/benchmarks/benchmark.py --input tests/generated/heldout.jsonl --labels tests/generated/labels/heldout.labels.jsonl --calls 250
python3 tests/benchmarks/benchmark.py --input tests/fixtures/adversarial.jsonl --labels tests/fixtures/adversarial.labels.jsonl --calls 4
python3 tests/benchmarks/end_to_end.py --calls 100000 --batch-size 250
python3 -m pip install -r tests/requirements-dev.txt
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m unittest discover -s tests -v
```

The pinned test extra enables an additional Hypothesis-generated critical-invariant property test. The suite also runs a deterministic 128-case suffix-noise check without optional packages.

The serial benchmark excludes SQLite writes. The end-to-end benchmark includes validation, HMAC verification, evaluation, nonce checks, and SQLite persistence in atomic batches; its reported per-call write latency is amortized across each batch. The scheduled burst benchmark exercises concurrent validation, HMAC, L1/L2 evaluation at 23 and 60 calls per second, but excludes persistence. All three exclude network and queue transport. See `SUBMISSION.md` for measured results and limitations.
