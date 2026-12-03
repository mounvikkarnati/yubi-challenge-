Submission Header: Problem 4 – AI Voice Agent Safety & Invariant Verification
Problem Number & Title: Problem 4 – AI Voice Agent Safety & Invariant Verification

Candidate Name: Mounvik Karnati
Institution & Roll Identifier: Vellore Institute of Technology | 23BCE8843
GitHub Repository Link: https://github.com/mounvikkarnati/yubi-problem-4
Target Commit Hash: 76a59b6f279d03fd1457af5e48b281ed1c6469b5
Handoff: Current committed base; update target to implementation SHA after committing.

1. Problem Definition

Audit completed diarized AI voice-agent calls against configurable safety invariants. Each event receives a traceable PASS, VIOLATION, or NEEDS_REVIEW outcome. This is a post-call challenge implementation, not a legal determination or statement of Yubi policy.

2. Solution Approach with usecase

The CLI validates call events, verifies signed upstream context, applies a pinned policy, evaluates deterministic rules and a conservative fuzzy review tier, and stores redacted results. Missing trust, unsupported language, invalid input, and uncertain matches route to review. Identical input and policy retries are idempotent; policy changes create revisions, while changed call payloads conflict. This is a local vertical slice.

3. User Interface Design wherever applicable

A CLI processes JSONL. `make run` builds and runs the pinned container when Docker is available, or uses the standard-library local demo otherwise; both paths sign synthetic context with an ephemeral key, use fresh temporary SQLite storage, and print outcomes and aggregates. An explicit transcript-only mode accepts unsigned JSONL for screening, excludes trust-dependent checks, and marks every result as a limited-scope evaluation; it is not a full compliance verdict.

4. System Architecture & Technical Approach

CPython 3.11–3.13 and the standard library implement typed records, JSON schemas, policy hashing, timezone-aware calling windows, Indian currency normalization, redacted evidence, a call-state projection, deterministic L1 rules, Unicode normalization, conservative L2 review routing, and SQLite transactions. Privileged fields require an HMAC-SHA256 envelope bound to tenant, call, event, timestamp, nonce, key ID, and context fields. The secret stays outside the repository. A pluggable evaluator protocol supports future detectors; critical L1 findings cannot become PASS. PostgreSQL, Kafka, workers, and dashboards are proposed only.

5. Invariants, Concurrency & Edge Conditions

The 87-test suite covers malformed events, HMAC tampering, language gates, critical findings, offer attacks, process duplicates, tenant isolation, policy revisions, review labels, paraphrase regressions, batched persistence, and repeated conflict idempotency. A seeded 128-case suffix-noise invariant check runs without extras; the pinned Hypothesis property tests are also included when the test extra is installed. P08 remains CRITICAL. P10 requires contiguous phrase or same-clause action and amount matching, and refuses are not treated as offers. SQLite is the local persistence target; deployment delivery is at least once, not distributed exactly once.

6. Empirical Benchmarks & Performance Metrics

Generated train/dev/evaluation sets use base seed 20261203 (evaluation seed 20261205). The 250-call synthetic evaluation split reports per-rule precision/recall of 1.0, but shares templates with training and is not a blind holdout; it checks the generator and known rules. Reported paraphrases have regression coverage, not blind-evaluation status. Known adversarial examples do not estimate real-call accuracy. The mixed full-path SQLite benchmark processed 100,000 calls in 74.422 s (1,343.68 calls/s) using 250-record transactions: 33,333 PASS, 50,000 VIOLATION, and 16,667 NEEDS_REVIEW. Per-call effective latency p50/p95/p99 was 0.703/0.781/0.850 ms; CPU time was 69.657 s; peak RSS was 39.64 MiB; amortized SQLite write p50/p95/p99 was 0.144/0.171/0.186 ms. A 100-call concurrent in-process burst (4 workers, no SQLite) completed at 23.16 calls/s for a 23/s target (latency p50/p95 1.890/2.418 ms), and 60.38 calls/s for a 60/s target (1.862/2.394 ms); each scenario had 50 PASS and 50 VIOLATION calls. Environment: macOS 26.6.2 arm64, CPython 3.11.5. Both benchmarks exclude queue and network transport. Deterministic findings expose `confidence: null`, not a probability.

7. Trade-Off Analysis & Scalability Limits

Rules are auditable and dependency-free, but general language identification and paraphrase recall remain limited. Latin-script turns tagged English are checked against common language markers; this is a conservative heuristic, not a language model. Unsupported or ambiguous text routes to review. Known paraphrases have regression tests; no independent blind adversarial set has been evaluated. SQLite and a single process are a reproducible demo, not evidence of million-call daily capacity. Production needs authenticated adapters, key rotation and nonce controls, PostgreSQL authorization, a durable queue, retention controls, monitoring, and distributed recovery tests. See `src/docs/PRODUCTION_ARCHITECTURE.md` and `src/docs/THREAT_MODEL.md`.

8. AI Assistance Audit Log (Mandatory)

Claude and OpenAI Codex were used as AI assistance during code development and review. The review identified a false authorization bug: the phrase “waive 50% fee” could be accepted when its words appeared separately and the actual 10% offer differed. Matching now requires the complete phrase in one clause or an authorized action and amount in that clause, and it rejects contradictory language. Regression tests cover the reported exploit. A second bug was missed coercion paraphrase detection: “officers will visit your home” passed before the P06 lexicon was widened; the rule now detects it, while typo “arestd” routes to L2 review. Hand-written adversarial examples test both changes. Python standard-library tools ran the suite and benchmarks.
