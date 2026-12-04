# AEGIS v0.1: authorization and guarded execution

Milestones 1 through 4 implement this flow:

```text
Untrusted request + separate host authentication evidence
  -> strict context validation and audience check
  -> trusted host identity verifier and claimed-identity comparison
  -> registered tool/revision/action lookup
  -> strict argument schema validation and explicit default expansion
  -> pure resource resolution and comparison
  -> deterministic policy matching
  -> typed decision (standalone evaluator)
  -> DENY stops; REQUIRE_APPROVAL creates pending state or validates a prior human grant
  -> atomically consume any required approval and commit admission
  -> commit redacted admission in local SQLite
  -> invoke bound synchronous handler with the same frozen effective request
  -> commit sanitized success/failure outcome, or report uncertainty
```

`models.py` owns strict immutable contracts and bounded JSON-like arguments.
`registry.py` owns host-authentication/resource protocols and tool contracts.
`policy/loader.py` owns bounded parsing; `policy/schema.py` owns structural
validation; `policy/engine.py` owns decision semantics and safe denial results.
`executor.py` owns invocation ordering and outcome reporting. `audit/` owns the
closed event schema, conservative metadata redaction, and transactional storage.
Executable bindings are explicit and separate from contract-only registrations.
`approval/` defines separate human identities and verification, a trusted authority,
versioned request binding, and transactional lifecycle transitions. The authority
shares the journal instance and audit redactor with its configured executors.

The host owns the verifier, authentication channel, registry, audience, trusted
schemas/resolvers, and policy source. The engine revalidates supplied Pydantic
instances, including instances made using unchecked construction. Frozen policy
models form the engine's snapshot; file watching and reloading are absent.

The engine treats expected invalid requests as denials with stable reasons.
Unexpected exceptions also deny with `INTERNAL_ERROR`. Process termination and
interrupts are not converted into decision results. Errors during engine
configuration raise `PolicyValidationError` and prevent successful construction.

The engine's internal evaluation returns its single prepared immutable snapshot
to the executor. The public evaluator exposes only the decision. The executor
constructs its own engine against the executable registry's contract snapshot;
callers cannot inject a decision service or prior ALLOW. Validators, defaults,
and resolvers run once per execution attempt, avoiding drift from repeated
preparation. The request passed to the handler is the exact snapshot matched by
the policy engine. Neither authentication evidence nor a raw input dict reaches
the tool handler.

Every executor call receives a fresh random attempt ID. Admission and outcome are
separate transactions on per-operation SQLite connections. Connections use
`synchronous=FULL`; admission must commit before invocation. Terminal events
require an existing matching admission and cannot be duplicated. The store permits
neither in-memory databases nor nondurable custom sinks. It stores only generated
identifiers, fixed codes, timestamps, and keyed metadata references.

See [execution and audit semantics](execution-and-audit.md) for failures, crash
windows, interruption behavior, privacy, and durability limitations.

Approval consumption uses conditional SQLite state updates and commits its
consumption event plus admission in one transaction. Grants bind to the exact
effective request, current policy digest, and authority instance; snapshots and
keys stay in memory, while persistent records store hashes and state. Concurrent
submissions cannot reuse a consumed grant. Database schema version 2 is additive.
See [the approval protocol](approval-protocol.md) for the independent human trust
boundary, expiration, cancellation, restart invalidation, and crash semantics.

The [local FastAPI demo](http-demo.md) adapts the executor and approval authority to HTTP.
