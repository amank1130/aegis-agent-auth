# Banking lab 1 — lost payment replies

From a development checkout with AEGIS installed, run
`python -m unittest -v tests.unit.test_banking_lab`. The test fixture wires
[the simulator](../examples/banking_lab.py) to GuardedExecutor and ApprovalAuthority.
It uses temporary SQLite files, synthetic identities and one fictional payer.
It has no payment network access.

1. A separate simulated human approves the exact request. The trusted handler
   commits intent before calling the provider with the unchanged request ID.
2. The provider binds that ID to the full request digest, receiver and policy.
   Its database row represents the debit itself. Equal calls return the same
   receipt. Mismatched payloads fail. A local attempt cannot be submitted twice.
3. After a timeout, a trusted host calls reconcile with the original request.
   It checks intent and recovers the provider decision by ID and digest if the
   local receipt is missing. This path never initiates payment. A tool error
   alone does not establish whether money moved.
4. An empty lookup, unavailable store or failed receipt write leaves the
   outcome uncertain. Only the simulated provider can finalize an unpaid ID.
   This irreversible decision also blocks delayed debits. Once recorded locally,
   the host can obtain one stable replacement ID via retry_id. It must obtain
   fresh approval for that ID with unchanged payment terms.

## Phase 2.1 transaction controls

Use fresh temporary databases for this fixture. The attempts schema changed.
The lab accepts INR up to 15,000 paise per payment and 25,000 paise across
the entire payer ledger. These illustrative values have no automatic reset.
The cumulative check counts all recipients and includes unresolved attempts.
Only a recorded final unpaid decision releases a reservation. SQLite serializes
the budget check, destination check and intent insert in one write transaction.
The provider call follows commit. Later destination changes affect future
admissions and cannot redirect an already admitted payment.

The trusted host calls verify_destination after independently checking an
account. The lab simulates this check. Each verification issues a new version
bound to the beneficiary and account. The human approves the version and
account as part of the exact request. The handler checks the current mapping
again before reserving funds. Keep verification and invoice issuance outside
the agent registry.

The original invoice-1 supports one replacement after final nonpayment.
The host uses new_invoice only for independently confirmed purchases.
Additional invoices share the same budget and cannot be retried under a
replacement ID. Issuing another invoice for the same purchase could cause
a duplicate debit. The fixture trusts the host to enforce purchase uniqueness.
The cap blocks excessive totals regardless of intent. It does not classify
fraud or detect patterns below the cap.

## Phase 2.1.1 delayed delivery and contention

Use a fresh fixture. Both sides share a temporary 32-byte lab secret.
The host saves an HMAC-authenticated ticket with the intent, binding the
request ID, digest, issue time and expiry. Keep the secret and ticket private.
Recovery reads the original ticket without extending its lifetime.

The provider checks its clock after acquiring the SQLite writer lock.
It accepts a charge only before both the authenticated expiry (two hours)
and a conservative key window (90 minutes from issuance). These are synthetic
values. The window simulates a cutoff for accepting retries. The lab keeps
final decisions permanently and does not model a provider losing its ledger.
An identical in-window delivery can return the existing receipt. The worker
never automatically resends.

An explicit void races atomically with a charge. Alternatively the provider
can close an expired ticket after a 30-second clock margin. It checks its
authoritative decision table under the same lock and preserves any paid
receipt. Only a confirmed unpaid decision releases funds. Missing evidence
requires human settlement review even after a day. No timer initiates payment.

BankingHost limits one host to two concurrent executor calls to reduce
contention on its shared audit journal. Approval validation happens after
waiting. Existing SQLite timeouts and audit requirements remain in force.
The original Windows run reported four successes before it counted debits.
Its cause remains unconfirmed. The tests now check both counts together,
including a separate ten-host race across independent audit journals with
one shared payer database. A forced audit lock must block the payment.

## Phase 2.2 settlement reports

Run `python -m unittest -v tests.unit.test_banking_lab` from the checkout.
[SettlementReview](../examples/settlement_lab.py) models a fallback when
there is no reliable negative lookup. Never register this host capability
or the provider's batch generator as an agent tool.

* A provider records acceptance time atomically with each synthetic debit.
  The fixture posts each debit exactly 72 hours later. This models a delayed
  batch across a weekend without assuming any real clearing schedule.
* The host checks a separate per-payer HMAC key, final status, exact IDs,
  request digests and report dates. The period must start by issuance and
  extend through ticket expiry plus 30 seconds plus the entire posting delay.
  A running, stale or future report cannot resolve the payment.
* Require at least one other locally confirmed payment in the same payer
  ledger with its full possible posting interval inside the period. Every
  such control must match by ID, digest and receipt. Payments recovered
  from reports cannot themselves establish completeness.
* An exact paid row recovers its receipt. Absence can establish nonpayment
  only when the host trusts provider-enforced expiry and all checks pass.
  Persist the report fingerprint and decision in one transaction. Replaying
  a report cannot create another replacement ID or authorize a debit.
* With no expiry guarantee, a miss stays uncertain. The trusted host may
  record risk acceptance after authenticating an allowed human. The local
  evidence table contains their synthetic reviewer ID, request ID, digest,
  action and time. Restrict access to this table. The record never releases
  a reservation, authorizes another payment or changes settlement status.

Use a fresh database and independent keys per payer. The simulator assumes
honest finality, complete reporting and a known upper bound on delays. One
control cannot detect every selective omission. If any assumption is in
doubt, keep the payment unresolved. The lab models unavailable expiry
assurance as a host setting. It does not emulate a live provider losing data.

## Phase 2.3 two-person review and emergency freeze

Use fresh databases. This fixture changes the ticket format and the intent
schema. Include the provider's current random epoch in the request before
review. It is a version identifier, never a credential.

* Every payment requires the existing primary approval. At or above
  13,000 paise (₹130), the trusted host also presents the same effective
  request to a second human. The example restricts the primary authority
  to reviewer/demo and Controls.countersign to checker/demo. Keep these
  identities separate and never expose the operator interface to an agent.
  The simulator assumes each identity represents a different person.
* The second review binds the request digest, including the amount,
  recipient, request ID and epoch. It expires at 300 seconds. The provider
  checks it again when committing the debit and records consumption in
  that transaction. Expired or duplicate reviews cannot refresh the same
  digest. A timed-out intent still needs reconciliation before replacement.
* A verified responder calls Controls.set_frozen with the expected epoch.
  A separate recovery operator can resume. Each committed transition
  rotates the epoch and records the operator, time and transition.
  A failed transition leaves the previous state in force. Confirm the
  freeze succeeded before relying on it.
* The freeze covers this provider database. A debit committed first
  remains paid. A freeze committed first blocks a new debit even if a
  worker already holds an authenticated ticket. Resume cannot revive
  old tickets or approvals. Lookup and settlement remain available.

The concurrency test uses SQLite triggers to observe debit and freeze
ordering over 30 races. The payment threshold and roles are laboratory
choices. Split payments below the threshold still share the cumulative
limit but do not require a second reviewer.

## Phase 2.4 independent credit reconciliation

Start with new databases. The provider settlement schema and authenticated
report format changed. Run the full lab from the project root with
`python -m unittest -v tests.unit.test_banking_lab`.

The synthetic provider writes the INR amount in paise to its settlement
table. In the same SQLite transaction it posts the credit to a separate
bank file with a distinct ledger ID. The lab requires rollback journals
and at least FULL synchronization for both files. A failed credit write
rolls back the debit and second approval consumption together. A failed
call can still leave local intent reserved pending reconciliation.

SettlementReview opens the credit file read-only and checks the payer
and pinned ledger ID. For the inclusive report period it compares the
count and total against the bank snapshot, then checks every ID, request
digest, receipt, posting time and amount. Swapping two amounts can preserve
both count and total. The individual comparisons catch that case. Missing
files, mismatches and incomplete evidence leave recovery uncertain. The
local decision and fingerprint of both sources commit together.

### Quiet accounts

If no eligible payment exists, the trusted host can call
`Payments.control_id(original_request)` while the original is unresolved.
It returns a stable ID for a single synthetic ₹1 payment to the fixture's
verified alice-1 account. Preparing the ID moves no funds. Submit a separate
request through the normal guarded executor and human review. The same
budget, freeze and replay rules apply. Include the control's entire
possible posting interval in the final report. A control prepared after a
period cannot prove coverage for that closed period. If no valid control
can be established, retain uncertainty and require manual review.

### Trust boundary

The credit data is independent of the report generator. This simulation
uses one trusted writer and a shared commit for debit and credit. It cannot
detect a compromised writer, coordinated omissions from both sources or
rollback of both stores. A live deployment would need a separately
administered bank feed and documented finality, currency and fee semantics.
Never derive the comparison totals from the provider report.

## Limits

The provider, its lookup channel, the local databases and the host are trusted.
Never expose provider methods or the handler directly to an agent. The model
assumes trusted clocks, permanent settlement records, atomic settlement
and one local store per payer. It does not simulate refunds, multiple tenants,
database rollback, compromised hosts or independent receipt authentication.
If local intent is lost, recovery stops. Do not recreate stores to resume
payments. A real provider would need documented equivalent guarantees.
This is a lab example outside the SDK package.
