# Architecture decisions

## Post-call first

This release audits completed, diarized calls. It does not make live-call control decisions. That keeps evaluation deterministic and makes the evidence trail inspectable. A future live guard could reuse policy and rule functions behind a streaming adapter after latency and interruption behavior are measured.

## Standard library and SQLite demo

The runtime uses CPython 3.11–3.13 and the standard library. SQLite provides a local transactional ledger with tenant/call audit revisions. Identical input and policy retries are idempotent, a new policy creates a revision, and changed input conflicts. It is not the multi-worker production authority. PostgreSQL with leases and a transaction covering verdict, review queue, and outbox is the proposed production path. Delivery remains at least once with idempotent effects.

## Deterministic L1 and conservative L2

Deterministic rules can emit violations with cited evidence. A pure-Python L2 scorer only routes uncertain near matches to review; it cannot issue a pass. The evaluator protocol provides an adapter boundary for future semantic candidates. Policy hashes identify each evaluation revision. Critical L1 findings cannot be merged into PASS.

## Trust boundary

Privileged contact, consent, verification, loan, and offer context is covered by an HMAC-SHA256 envelope. The signature binds tenant ID, call ID, event ID, issue time, nonce, key ID, and each privileged field. Verification checks a five-minute time window, configured key ID, and constant-time signature equality. Missing, expired, mismatched, or unverifiable context routes to review. The key is injected through `VOICEGUARD_CONTEXT_HMAC_KEY`; it is never stored in the repository. The event identity binding makes a copied envelope invalid for a different event. The SQLite demo also persists tenant-scoped nonce hashes and rejects reuse across events. Production should retain this replay check in a shared store and rotate keys through a managed key service.

## Scale limits

The latest 100,000-call mixed full path includes validation, HMAC verification, L1/L2, and SQLite writes: 515.60 calls/second, p50 1.665 ms, p95 3.855 ms, and p99 5.680 ms. It included 33,333 PASS, 50,000 VIOLATION, and 16,667 NEEDS_REVIEW outcomes. CPU time was 139.917 s; peak RSS was 30.12 MiB. SQLite write latency was p50 1.068 ms, p95 3.246 ms, and p99 5.077 ms. Environment: macOS 26.6.2 arm64, CPython 3.11.5. It excludes queue and network delivery. This is a single-process demo measurement, not production capacity. SQLite write serialization is the first expected bottleneck; a production deployment needs PostgreSQL partitioning, bounded workers, queue transport, and independent recovery benchmarks.

The 100-call scheduled burst benchmark uses four workers and a signed mix of safe and unsafe calls. It completed at 23.16 calls/s for a 23/s target and 60.38 calls/s for a 60/s target. It measures validation, HMAC, L1/L2, and queue delay, but excludes SQLite persistence and network transport.

## Rule and language limits

The text layer applies NFKC, casefolding, whitespace cleanup, and alphabetic repeated-character collapse. English coverage is broadest; romanized Hindi, selected Devanagari phrases, and a small Telugu lexicon are covered. A language tag alone is not treated as proof of English: Latin text is checked against common non-English markers and a minimum English signal, with ambiguous cases routed to review. This is a lexical heuristic, not a general-purpose language identifier. Rule metrics are measured on synthetic scenarios and hand-authored adversarial regressions; they are not a blind test and do not estimate real-call accuracy. Ground truth and signed upstream context remain prerequisites for meaningful P02/P04/P07 decisions.
