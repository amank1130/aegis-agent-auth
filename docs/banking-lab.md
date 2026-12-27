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

## Limits

The provider, its lookup channel, both databases and the host are trusted.
Never expose provider methods or the handler directly to an agent. The model
assumes trusted clocks, permanent settlement records, atomic settlement
and one local store per payer. It does not simulate refunds, multiple tenants,
database rollback, compromised hosts or independent receipt authentication.
If local intent is lost, recovery stops. Do not recreate stores to resume
payments. A real provider would need documented equivalent guarantees.
This is a lab example outside the SDK package.
