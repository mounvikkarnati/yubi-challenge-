# Problem 4 – AI Voice Agent Safety & Invariant Verification

**Candidate Name:** Mounvik Karnati
**Institution & Roll Identifier:** Vellore Institute of Technology | 23BCE8843
**GitHub Repository Link:** [yubi-problem-4](https://github.com/mounvikkarnati/yubi-problem-4)
**Target Commit Hash:** 0000000000000000000000000000000000000000

## 1. Problem Definition

Audit completed diarized AI voice-agent calls for configurable safety-policy violations. Each accepted input receives a traceable PASS, VIOLATION, or NEEDS_REVIEW outcome. This is a post-call challenge implementation, not a live-call controller, legal determination, or statement of Yubi policy.

## 2. Solution Approach with usecase

1. An operator supplies completed-call JSONL and trusted contact, consent, verification, loan, and offer context.
2. VoiceGuard validates schema and timestamps, hashes the canonical input, and pins one policy snapshot.
3. Deterministic L1 checks produce a verdict and redacted evidence; missing or uncertain context routes to review.
4. SQLite stores one tenant/call outcome and an outbox event. Identical retries return the original; changed payloads create a conflict event and cannot overwrite it.
5. The operator reviews JSON output and queued outcomes. PostgreSQL is the proposed production authority.

The trade-off favors a reproducible, deterministic post-call vertical slice over starting with Kafka and external semantic models; it keeps a small deployment surface while accepting lower semantic recall.

## 3. User Interface Design wherever applicable

The interface is a command-line JSONL processor. `make run` audits the bundled synthetic examples end to end and prints verdicts plus aggregate counts.

## 4. System Architecture & Technical Approach

Python 3.11.11 and the standard library implement typed records, policy hashing, timezone-aware calling windows, evidence redaction, an explicit call-state projection, rule evaluation, and SQLite transactions. Calling eligibility compares the customer-local minute against a start-inclusive, end-exclusive window. Decimal parsing handles rupees, lakh, and crore notation; structured rates and dates are compared with supplied ground truth. Canonical JSON hashes support idempotency, while `(tenant_id, call_id)` is the SQLite primary key. No LLM is enabled by default.

## 5. Invariants, Concurrency & Edge Conditions

Tests cover malformed records, call-ID conflicts, duplicate/concurrent retries, tenant-scoped lookup, attributable human review, metadata-only verification claims, source allowlists, low ASR confidence, DNC, evidence redaction, calling-window boundaries, DST conversion, number/date grounding, interruption joining, stop behavior, prompt injection, and CLI ingestion. Critical L1 findings cannot produce PASS. SQLite transactions are idempotent on `(tenant_id, call_id)`; deployment delivery is at least once, not distributed exactly once.

## 6. Empirical Benchmarks & Performance Metrics

Measured serial L1 run: 100,000 evaluations in 17.885 s (5,591 evaluations/s); p50 0.135 ms, p95 0.259 ms, p99 0.399 ms. Environment: macOS 26.6.2 arm64, CPython 3.11.5. Dataset: 200 held-out synthetic calls (seed 20261205; 68 labelled unsafe, 132 benign) repeated 500 times. On the 200 unique labelled calls, all eight represented rule IDs had precision and recall 1.00 (68 TP/132 TN each; Wilson 95% interval 0.9465–1.000). These labels are generated from the same synthetic scenarios, so these scores validate the vertical slice and do not estimate performance on real calls. A separate scheduled-concurrency run on the same machine submitted 100 calls at each target rate with four workers: achieved 23.21/s and 60.43/s; p95 queue delay 0.176 ms and 0.172 ms. It used the two bundled examples and excluded SQLite writes and network I/O. Scores are deterministic flags, not calibrated probabilities.

## 7. Trade-Off Analysis & Scalability Limits

A dependency-free deterministic baseline favors reproducibility and auditability over semantic recall. Keyword rules can miss paraphrases and need human review for unsupported languages and ambiguous speech. At 10× target volume (1 million calls/day), the single-process evaluator and SQLite serialized writer are the expected bottlenecks; this was not benchmarked end to end. Production should move to PostgreSQL transactions with time/tenant partitioning, authenticated upstream adapters, bounded workers, and a durable queue. Raw transcripts are not persisted by this demo; production needs encryption, access control, retention, and deletion controls.

## 8. AI Assistance Audit Log (Mandatory)

OpenAI Codex (GPT-6) assisted with implementation and review; Python standard-library tools were used for execution and testing. No other LLM or AI development utility was used. A first draft trusted every verification source except `caller_metadata`; review found that arbitrary source labels could pass, so the gate now uses a policy allowlist and a regression test for an invented source. A state-machine test also caught terminal-stop handling being overwritten by a closure phrase; terminal precedence was corrected and tested.
