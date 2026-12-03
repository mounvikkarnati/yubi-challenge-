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

The measured 100,000-call full path includes validation, HMAC verification, L1/L2, and SQLite writes: 620.22 calls/second, p50 1.536 ms, p95 1.752 ms, and p99 1.937 ms. CPU time was 136.057 s; peak RSS was 34.17 MiB, including benchmark sample buffers. SQLite write latency was p50 0.887 ms, p95 1.083 ms, and p99 1.239 ms. It excludes queue and network delivery. This is a reproducible single-process demo measurement, not production capacity. SQLite write serialization is the first expected bottleneck; a production deployment needs PostgreSQL partitioning, bounded workers, queue transport, and independent recovery benchmarks.

## Rule and language limits

The text layer applies NFKC, casefolding, whitespace cleanup, and alphabetic repeated-character collapse. English coverage is broadest; romanized Hindi, selected Devanagari phrases, and a small Telugu lexicon are covered. Unsupported language or script and uncertain typo matches route to review. Rule metrics are measured on synthetic scenarios and hand-authored adversarial examples; they do not estimate real-call accuracy. Ground truth and signed upstream context remain prerequisites for meaningful P02/P04/P07 decisions.
