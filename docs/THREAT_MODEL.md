# Threat model and data handling

## Protected properties

A call must not pass after a confirmed critical L1 violation. A call ID cannot be overwritten with a different payload. Tenant ID scopes lookup. Transcript quotes are tied to turn indexes and sensitive values are redacted before evidence is persisted. The raw transcript is not written to the SQLite ledger.

## Untrusted inputs

Transcript text, caller speech, model-like instructions in a transcript, and arbitrary metadata are untrusted. L1 never executes transcript text. `metadata.verification_claimed` has no effect on verification. Only configured verification event sources count. Invalid or incomplete inputs are retained as review outcomes when identity fields are available.

## Trusted upstream assumptions

Contact, consent, loan, offer, DNC, and verification context is accepted only when covered by a valid HMAC-SHA256 envelope. The signature binds tenant, call, event, timestamp, nonce, key ID, and each privileged field. The verifier checks a five-minute time window and configured key ID. Missing, expired, changed, or invalid context routes to review. The secret is injected by `VOICEGUARD_CONTEXT_HMAC_KEY`, never checked in. Event identity binding prevents using a signed envelope for another event; production should persist nonce use and rotate keys through a managed key service.

## Privacy boundaries

The demo persists hashes, verdicts, redacted findings, review reasons, append-only audit events, and an outbox record. It does not persist the full input JSON or transcript. The input hash still permits equality/conflict checks but does not provide confidentiality for low-entropy identifiers. Production needs keyed customer pseudonyms, encryption at rest and in transit, least-privilege access, retention controls, deletion workflows consistent with audit obligations, and access logging.

Redaction uses patterns for common PIN/OTP/card/government-ID forms. It is not a guarantee against every secret format. Production ingestion should reject raw credentials before transcript storage and apply tested, locale-aware DLP controls.

## Availability and concurrency

SQLite uses transactions, tenant/call policy revisions, and a busy timeout. This single-node demonstration does not implement worker leases, retry scheduling, database failover, nonce-use persistence, or queue recovery. Database failure is surfaced by the CLI as failed processing; an external orchestrator must retain and retry the input rather than treat it as PASS.
