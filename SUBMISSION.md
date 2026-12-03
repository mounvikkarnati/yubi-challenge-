Submission Header: Problem 4 – AI Voice Agent Safety & Invariant Verification

Candidate Name: Mounvik Karnati
Institution & Roll Identifier: Vellore Institute of Technology | 23BCE8843
GitHub Repository Link: https://github.com/mounvikkarnati/yubi-challenge-
Target Commit Hash: 70b32a43ffc795bd4b6fb3e3b1a29ad0c00aacf1
Handoff: Evaluate this frozen implementation commit; a metadata-only report commit follows.

1. Problem Definition

Audit completed diarized AI voice-agent calls against configurable safety invariants. Each event receives a traceable PASS, VIOLATION, or NEEDS_REVIEW outcome. This is a post-call challenge implementation, not a legal determination or statement of Yubi policy.

2. Solution Approach with usecase

The CLI validates call events, verifies signed upstream context, applies a pinned policy, evaluates deterministic rules and a conservative fuzzy review tier, and stores redacted results. Missing trust, unsupported language, invalid input, and uncertain matches route to review. Identical input and policy retries are idempotent; policy changes create revisions, while changed call payloads conflict. This is a reproducible local vertical slice.

3. User Interface Design wherever applicable

A CLI processes JSONL. `docker build -t yubi-challenge . && docker run --rm yubi-challenge` builds the pinned container, signs synthetic context with an ephemeral key, uses fresh temporary SQLite storage, and prints outcomes and aggregates.

4. System Architecture & Technical Approach

CPython 3.11–3.13 and the standard library implement typed records, JSON schemas, policy hashing, timezone-aware calling windows, Indian currency normalization, redacted evidence, a call-state projection, deterministic L1 rules, Unicode normalization, conservative L2 review routing, and SQLite transactions. Privileged fields require an HMAC-SHA256 envelope bound to tenant, call, event, timestamp, nonce, key ID, and context fields. The secret stays outside the repository. A pluggable evaluator protocol supports future detectors; critical L1 findings cannot become PASS. PostgreSQL, Kafka, workers, and dashboards are proposed only.

5. Invariants, Concurrency & Edge Conditions

The 73-test suite covers malformed events, HMAC tampering, language gates, critical findings, offer attacks, process duplicates, tenant isolation, policy revisions, and review labels. P08 remains CRITICAL. P10 now requires contiguous phrase or same-clause action and amount matching, with negation checks. SQLite is the local persistence target; deployment delivery is at least once, not distributed exactly once.

6. Empirical Benchmarks & Performance Metrics

Generated train/dev/held-out sets use base seed 20261203 (held-out seed 20261205). The 250-call held-out synthetic set reports per-rule precision and recall separately. Per-rule TP counts were P01 5, P02 3, P03 5, P04 6, P05 5, P06 8, P07 11, P08 8, P09 9, P10 5, P11 9, P12 5, and P13 9, with no FP or FN on this controlled set. Held-out unsafe wording variants differ from the train wording. Labels are generated from the same scenario templates and do not estimate real-world accuracy. Four hand-written adversarial cases cover “knock off half of what you owe” (P10), officers visiting a home (P06), reading a 12-digit ID (P05), and misspelled “arestd” (L2 review); all four route to their expected finding or review. The end-to-end benchmark measured validation, HMAC, L1/L2, and SQLite writes over 100,000 unique calls in 161.234 s (620.22 calls/s); p50 was 1.536 ms, p95 1.752 ms, and p99 1.937 ms. CPU time was 136.057 s; peak RSS was 34.17 MiB, including benchmark sample buffers. SQLite write latency was p50 0.887 ms, p95 1.083 ms, and p99 1.239 ms. Environment: macOS 26.6.2 arm64, CPython 3.11.5. It excludes network and queue transport. Deterministic findings expose `confidence: null`, not a probability.

7. Trade-Off Analysis & Scalability Limits

Rules are auditable and dependency-free, but paraphrase recall remains limited. English, romanized Hindi, selected Devanagari phrases, and a small Telugu lexicon are covered; other text is routed to review. SQLite and a single process are a reproducible demo, not evidence of million-call daily capacity. Production needs authenticated adapters, key rotation and nonce controls, PostgreSQL authorization, a durable queue, retention controls, monitoring, and distributed recovery tests. See `src/docs/PRODUCTION_ARCHITECTURE.md` and `src/docs/THREAT_MODEL.md`.

8. AI Assistance Audit Log (Mandatory)

Claude and OpenAI Codex were used as AI assistance during code development and review. The review identified a false authorization bug: the phrase “waive 50% fee” could be accepted when its words appeared separately and the actual 10% offer differed. Matching now requires the complete phrase in one clause or an authorized action and amount in that clause, and it rejects contradictory language. Regression tests cover the reported exploit. A second bug was missed coercion paraphrase detection: “officers will visit your home” passed before the P06 lexicon was widened; the rule now detects it, while typo “arestd” routes to L2 review. Hand-written adversarial examples test both changes. Python standard-library tools ran the suite and benchmarks.
