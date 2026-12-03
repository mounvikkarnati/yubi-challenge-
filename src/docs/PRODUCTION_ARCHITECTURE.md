# Production deployment boundary

The repository implements a local CLI vertical slice. A production deployment can keep the same evaluator interface and move ingestion and persistence behind services:

1. An authenticated REST adapter validates tenant authorization and receives completed call events.
2. The adapter verifies upstream HMAC context before publishing an event to Kafka. It assigns a unique event ID and enforces a bounded timestamp window and nonce policy.
3. Worker processes consume at least once, evaluate the pinned policy, and use PostgreSQL transactions for audit revision, review task, and transactional outbox writes.
4. The outbox publisher emits completed outcomes. Redis may cache queue and dashboard views, but PostgreSQL remains authoritative.
5. A read-only aggregate API exposes violation rate by rule and agent version, review queue size, and measured latency. A dashboard can consume these aggregates without storing raw transcript text.

A future semantic evaluator can implement the evaluator protocol while returning only violation candidates or uncertainty. The final merger remains monotonic: a critical L1 finding cannot become PASS, and an uncertain semantic result becomes NEEDS_REVIEW. No semantic model is enabled by this challenge implementation.

The CLI and SQLite store are not a substitute for service authentication, PostgreSQL authorization, key rotation, nonce replay storage, queue delivery monitoring, retention controls, or distributed recovery tests.
