# Banking lab 1 — lost payment replies

From a development checkout with AEGIS installed, run
`python -m unittest -v tests.unit.test_banking_lab`. The test fixture wires
[the simulator](../examples/banking_lab.py) to GuardedExecutor and ApprovalAuthority.
It uses temporary SQLite files, synthetic identities and one fictional invoice.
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

## Limits

The provider, its lookup channel, both databases and the host are trusted.
Never expose provider methods or the handler directly to an agent. The model
assumes permanent key retention, atomic settlement and one local store per
invoice. It does not simulate provider key expiry, refunds, multiple tenants,
database rollback, compromised hosts or independent receipt authentication.
If local intent is lost, recovery stops. Do not recreate stores to resume
payments. A real provider would need documented equivalent guarantees.
This is a lab example outside the SDK package.
