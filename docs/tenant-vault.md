# Two-tenant vault acceptance trial

Run `python -m unittest -v tests.unit.test_tenant_vault` with AEGIS installed
from the repository root. Both customers use the same agent ID, document name,
operation ID, shared executor, approval authority and SQLite journal. Their
verified scopes, reviewers, source bytes and inbox directories differ.

The host chooses the source and inbox using the verified scope. The tool checks
the selected source digest before delivery. The trial compares every received
file with the independent fixture bytes and checks both inboxes after denied
attempts. Simultaneous authorized requests must deliver one file per tenant.

Revocation removes a synthetic session and serializes with execution under a
per-tenant lock. Once revocation returns, the executor's verifier rejects that
session even with a previously approved reference. An export already inside
the critical section may finish first. This is a single-process service fixture;
distributed revocation, production authentication and tenant-specific OS
permissions require separate deployment verification.

## Cross-process revocation

Run `python -m unittest -v tests.unit.test_distributed_revocation` from the
checkout. Host A reviews the complete canonical request over a private control
pipe and sends its approval decision to the SDK authority on worker B. Worker B
owns that approval throughout its life. This exercise does not make approval
references portable between independent SDK authorities.

Both hosts use one host-controlled SQLite session database on the same machine.
The synthetic tokens authorize one configured analyst identity; only token
hashes are stored. Admission takes a write transaction before checking access
and holds it until the executor returns. Revocation uses the same lock and
returns after commit. A fresh process reads current access before consulting
any approval. A lock or database error prevents entry into the executor.

The overlap test pauses inside the connector after observing durable admission,
starts revocation, then releases delivery. It inspects the actual bytes and
ordered transaction records. The denial test checks the SDK audit reason before
and after worker restart. The diagnostic ordering table is test evidence; a
crash can leave delivery and this table out of sync.

This design serializes even unrelated sessions and may delay revocation behind
slow tool calls. It is a same-machine fixture, not a multi-region access store.
Revocation cannot recall bytes that have already been sent. The trusted control
pipe is for the synthetic reviewer only and must never be exposed to an agent.
