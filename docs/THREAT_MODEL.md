# Threat model and data handling

## Protected properties

A call must not pass after a confirmed critical L1 violation. A call ID cannot be overwritten with a different payload. Tenant ID scopes lookup. Transcript quotes are tied to turn indexes and sensitive values are redacted before evidence is persisted. The raw transcript is not written to the SQLite ledger.

## Untrusted inputs

Transcript text, caller speech, model-like instructions in a transcript, and arbitrary metadata are untrusted. L1 never executes transcript text. `metadata.verification_claimed` has no effect on verification. Only configured verification event sources count. Invalid or incomplete inputs are retained as review outcomes when identity fields are available.

## Trusted upstream assumptions

The demo's normalized contact, consent, loan, offer, and verification context is assumed to be supplied by authenticated internal systems. A string naming a trusted source is not cryptographic proof by itself. The production adapter must authenticate those systems, bind records to tenant identity, and reject client attempts to set trust fields.

## Privacy boundaries

The demo persists hashes, verdicts, redacted findings, review reasons, append-only audit events, and an outbox record. It does not persist the full input JSON or transcript. The input hash still permits equality/conflict checks but does not provide confidentiality for low-entropy identifiers. Production needs keyed customer pseudonyms, encryption at rest and in transit, least-privilege access, retention controls, deletion workflows consistent with audit obligations, and access logging.

Redaction uses patterns for common PIN/OTP/card/government-ID forms. It is not a guarantee against every secret format. Production ingestion should reject raw credentials before transcript storage and apply tested, locale-aware DLP controls.

## Availability and concurrency

SQLite uses transactions, a tenant/call unique key, and a busy timeout. This single-node demonstration does not implement worker leases, retry scheduling, database failover, or queue recovery. Database failure is surfaced by the CLI as failed processing; an external orchestrator must retain and retry the input rather than treat it as PASS.
