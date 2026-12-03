# Architecture decisions

## Post-call first

This release audits completed, diarized calls. It does not make live-call control decisions. That keeps evaluation deterministic and makes the evidence trail inspectable. A future live guard could reuse policy and rule functions behind a streaming adapter after latency and interruption behavior are measured.

## Standard library and SQLite demo

The vertical slice uses Python 3.11 and the standard library so the demo is reproducible without external credentials or services. SQLite provides a local transactional ledger and unique tenant/call key. It is not the multi-worker production authority. PostgreSQL with `FOR UPDATE SKIP LOCKED`, leases, and a transaction covering verdict, findings, review queue, and outbox is the proposed production path. Delivery remains at least once with idempotent effects.

## Deterministic L1 only

Every call receives deterministic rules. No model can force a pass. The policy loader pins a canonical SHA-256 hash per call. Missing context, unsupported time zones, and low ASR confidence route to review. An external semantic reviewer is intentionally omitted from the default build.

## Trust boundary

`contact_context_source`, `consent_source`, and verification event sources must be populated by an authenticated internal adapter, not accepted directly from caller-controlled metadata. This demo accepts already-normalized JSON records and only trusts sources in the policy allowlist; it does not implement gateway authentication or signatures. Production must authenticate the adapter and enforce tenant authorization before records reach this process.

## Scale limits

The 100,000 calls/day figure is a workload target. One serial benchmark measured 100,000 in-process L1 evaluations at 5,591 evaluations/second on macOS 26.6.2 arm64 with CPython 3.11.5. It excludes persistence, network delivery, key management, and retention; a separate 100-call scheduled run at 23 and 60 calls/second is also in `SUBMISSION.md`. These are evaluator measurements only, not persisted-system capacity. At larger scale, SQLite write serialization is the first known bottleneck; replace it with PostgreSQL sharding/partitioning by tenant and time, bounded worker pools, and an independently measured durable queue. No 100k/15s claim is made.

## Rule limitations

Keyword and structured-term rules are a high-recall challenge baseline, not a semantic language model. English and a small romanized-Hindi phrase set are covered. Other languages, paraphrases, sarcasm, noisy diarization, and subtle pressure can be missed or require review. Ground truth and trusted upstream context remain prerequisites for meaningful P02/P04/P07 decisions.
