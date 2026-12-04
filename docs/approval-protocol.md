# Authenticated approval protocol (Milestone 4)

An approval authorizes one exact effective request, authenticated again at use.
It cannot override an explicit denial. No LLM output, claimed role, caller-supplied
decision, or reference possession alone provides approval authority.

## Host configuration and review boundary

The host creates one `ApprovalAuthority` with the same `SQLiteAuditJournal`
instance and audience as its executors, an independent `ApproverVerifier`, and an
explicit frozen allowlist of `ApproverIdentity(approver_id, scope)` values. The
approver verifier must authenticate human-session evidence independently of agent
requests. Its return value must be exactly `ApproverIdentity`, not an agent
identity, claims dict, boolean, or model-generated text. Authentication and
allowlist membership are checked separately for every review or lifecycle action.
The authenticated approver's scope must match the requested agent's scope.

Never expose the authority, its verifier, human credentials, tool implementations,
or direct journal APIs to an untrusted agent. The SDK cannot sandbox arbitrary
Python code or identify a human without a trustworthy host authentication channel.
Production identity providers and a web approval UI are not implemented.

Existing executors without an authority remain fail-closed for `REQUIRE_APPROVAL`.
Supplying a reference to such an executor also blocks. The explicit configuration
prevents an accidental permitting fallback when the approval service is absent.

## Workflow and public APIs

1. `executor.execute(request, authentication=agent_evidence)` performs ordinary
   identity, contract, resource, and policy checks. `DENY` stops. For
   `REQUIRE_APPROVAL`, a configured authority records a pending row and a redacted
   `APPROVAL_PENDING` event in one transaction. The result is `BLOCKED` with
   reason `APPROVAL_PENDING` and an opaque `approval_reference`.
2. The host calls `authority.review(reference, authentication=human_evidence)`.
   A successful result is an immutable `ApprovalReview` containing the frozen
   effective request, binding, policy digest, state, and expiration. Failures
   return a safe `ApprovalResult` without request data.
3. A trusted human surface displays the entire resolved operation and all
   security-relevant arguments, including validated defaults. After explicit
   confirmation, the host calls `approve(reference, expected_binding=review.binding,
   authentication=human_evidence)`. `reject` and `cancel` use the same signature.
   Passing a binding from another request fails. SDK approval methods never parse
   approval-like text or accept a caller identity as authentication evidence.
4. The executor receives the reference separately from the request body through
   `execute(..., approval_reference=reference)`. It freshly authenticates the agent,
   prepares one immutable effective snapshot, and evaluates its configured policy.
   Denial always wins. With `REQUIRE_APPROVAL`, it validates the exact grant and
   atomically consumes it with execution admission before invoking the handler.

Successful approved execution retains the policy's `REQUIRE_APPROVAL` decision in
`ExecutionResult.authorization` and sets `approval_used=True`. Its audit admission
records `ALLOW / APPROVAL_VALIDATED`. The same effective object matched by policy
is passed to the handler. The reference is single use, including when the handler
fails or its post-execution event cannot be persisted.

If a caller supplies a reference while the new policy returns `ALLOW`, the
executor blocks that approval-bearing attempt with `APPROVAL_POLICY_CHANGED`.
It never silently ignores a stale/invalid reference. An independent request
without the reference is evaluated under its current policy in the normal way.

## Binding and opaque references

References are 32 cryptographically random bytes encoded as canonical, unpadded
base64url (43 characters). SQLite stores only a domain-separated SHA-256 hash of
the reference. The authority's in-memory lookup also uses that hash. Raw references
are returned only to the requesting trusted caller and are absent from result
reprs and audit records. Treat references as sensitive; explicit serialization of
whole dataclasses can still expose their fields.

The binding is HMAC-SHA-256 over versioned canonical JSON containing:

- The authenticated agent ID and scope.
- Audience, request ID, tool ID and revision, action, and resolved resource.
- The entire immutable effective argument object, including validated defaults.
- SHA-256 of the complete validated policy document.
- A random authority-instance namespace.

Canonical JSON sorts object keys, preserves scalar types, and forbids non-finite
numbers. The SDK's existing argument subset excludes floats and arbitrary Python
objects. Missing arguments and explicitly supplied identical defaults bind to the
same effective operation; any effective change invalidates the grant. Unicode
and resource identifiers use exact matching without implicit normalization.

The policy digest includes rule IDs and list order as well as effects and
conditions. Even semantically equivalent policy edits conservatively invalidate
old grants. Hosts must bump tool revisions when implementations, schemas, or
resource semantics change. A digest cannot detect a host changing code while
reusing its revision.

Binding/HMAC keys, raw snapshots, and successful human-approval evidence remain in
memory. SQLite has only hashes, namespace, bounded state/expiry metadata, a hashed
approver reference, and a generated consumption attempt ID. The authority also
requires its in-memory record of a successful human approval; changing a database
row from pending to approved does not establish that evidence.

## States, expiration, and revocation

```text
PENDING  -> APPROVED | REJECTED | CANCELLED | EXPIRED
APPROVED -> CONSUMED | CANCELLED | EXPIRED
```

Rejected, cancelled, expired, and consumed references are terminal. Approval
cannot be renewed by resubmitting `approve`; rejecting an already approved grant
is disallowed, while cancellation explicitly revokes it before consumption.
Any currently authorized approver in the same scope may cancel an active grant.

TTL starts at pending creation, defaults to 300 seconds, and must be an integer
between 1 and 3,600 seconds. Expiration is enforced at the exact deadline using
both wall-clock and monotonic deadlines. Wall-clock rollback cannot extend a
grant beyond its monotonic lifetime. Checks run after the SQLite write lock is
acquired and again immediately before consumption updates. Expiration is an
admission condition, not an in-flight tool timeout: storage commit or scheduling
can delay invocation after that validation point.

Expiry is lazy on review, lifecycle actions, or use. At the bounded in-memory
capacity, creation reclaims expired slots with durable expiration events. The
default capacity is 1,024 and configurable range is 1–4,096. History is retained;
there is no background thread, automatic deletion, per-agent rate limit, or disk
retention policy. The host must control pending-request volume and storage capacity.

External account revocation does not automatically revoke an already approved
grant. Cancel it or replace/retire the authority. Fresh agent authentication is
still required at execution. Approver allowlists are immutable configuration.

## Atomicity, replay, and failure behavior

Consumption uses one `BEGIN IMMEDIATE` SQLite transaction to:

1. Check namespace, scope, state, deadlines, request binding, and human evidence.
2. Conditionally change `APPROVED` to `CONSUMED` with the attempt ID.
3. Insert the redacted `APPROVAL_CONSUMED` event.
4. Insert and verify the durable `ADMISSION` event for that same attempt.
5. Commit with `synchronous=FULL` before returning admission to the executor.

The authority serializes local snapshot access; SQLite's conditional update and
transaction enforce the persistent single-use transition. Concurrent executors
sharing an authority can admit only one call for a reference. Cancellation and
consumption race at that transition: cancellation winning blocks invocation;
consumption winning cannot be revoked after admission. The ordinary journal API
rejects separately appended approval-consumption or approved-admission events.

Database/insert/commit failures roll back state and both events when uncommitted,
and the tool is not invoked. Failed approval/rejection/cancellation audits likewise
prevent their state changes. If commit actually succeeds but its acknowledgment
fails, the executor conservatively does not invoke; the reference may be burned
with an admission but no terminal event. It must not be automatically retried.

The database and tool effects cannot share an atomic transaction. A crash after
consumption/admission may precede invocation, occur during partial effects, or
follow completion. An admission without a terminal event means unknown outcome.
Tool exceptions and post-execution audit failures never rearm a grant; outcome
logging failure returns `OUTCOME_UNCERTAIN` with output suppressed. Process-control
exceptions are re-raised after best-effort interruption logging.

## Audit, storage compatibility, and limitations

Lifecycle kinds cover pending creation, approval, rejection, cancellation,
expiration, and consumption. Events contain only generated IDs, fixed codes,
timestamps, and keyed references, including approval and approver references.
Raw arguments, credentials, policy text, reference tokens, rejection free text,
and tool outputs are never persisted. No free-form rationale field is accepted.
Direct request/review/result dumps remain sensitive and must not be used as logs.

Database schema version 2 adds the approvals table without deleting or rewriting
old audit rows. Existing version-1 event JSON remains readable. Older SDK
constructors reject version-2 databases; stop older running writers before upgrade.
Migrations and pending creation use transactions.
Filesystem/storage administrators remain trusted; SQLite is not encrypted or
tamper-evident, and storage must honor synchronization. No OS ACLs are modified.

Restart or replacing the authority changes its namespace and keys and invalidates
all outstanding references. Durable history survives, but grants cannot resume
after a restart or be shared by independent authorities/processes. There is no
distributed approval protocol or durable secret-key management in v0.1.

Policy is an immutable executor snapshot, with no file watcher or live reload.
Hosts must retire old executors and their authority when changing policy; merely
creating a new executor does not disable an old object still reachable by trusted
host code. Each fresh execution checks its configured policy and digest. Request
IDs are bound data, not idempotency keys: separately requested and separately
approved references may authorize multiple identical operations. Exactly-once
external side effects and resource race defenses remain outside the SDK.

See `examples/approval_workflow.py` for an entirely local synthetic fixture.
The fixture supplies a separate host human action in code; it is not a production
authentication integration or automatic approval feature. FastAPI is deferred
to Milestone 5.
