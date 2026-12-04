# Guarded execution and audit semantics

Milestone 3 adds synchronous local execution. The SDK performs no network calls,
scans, privileged operations, or production integrations. It cannot sandbox tool
code; the host owns authentication, handlers, schemas, resolvers, and policy.

## Invocation boundary

`ToolSpec` and `ToolRegistry` remain contract-only APIs. A `ToolBinding` pairs a
validated contract with a synchronous callable accepting one `AuthorizationContext`.
`ExecutableToolRegistry` snapshots those bindings and derives the corresponding
contract registry. Binding duplicates, non-callables, and async/generator handlers
are rejected. There is no registry `execute` method.

`GuardedExecutor` builds a policy engine from that contract snapshot and host
configuration. Every call authenticates evidence independently of request claims,
validates audience/tool/revision/action, expands and validates argument defaults,
resolves and verifies the resource, and evaluates policy. The internal result
contains the exact frozen effective request matched by policy. That same object
is passed to the handler; no second schema/default/resolver pass can change it.

The public `PolicyEngine.evaluate` remains decision-only. The executor never accepts
a caller-supplied `DecisionResult` as authority. `DENY` blocks; `REQUIRE_APPROVAL`
creates pending state with a configured authority, or blocks when absent. A supplied
opaque reference must validate through that authority's authenticated workflow.
Malformed
configuration prevents executor creation. Unexpected pre-invocation errors block.

## Durable event ordering

Each execute call generates a random attempt ID. For an allowed request:

1. Create a structured `ADMISSION` event for the authorized request.
2. Begin an immediate SQLite transaction, insert and verify the event, then commit.
3. Only after a successful commit receipt, invoke the registered handler once.
4. Commit a `TOOL_SUCCEEDED`, `TOOL_FAILED`, or interruption event separately.

SQLite uses local file storage, rollback journaling, `synchronous=FULL`, bounded
lock waits, and a fresh connection per operation. In-memory/URI stores and
nondurable custom sinks are rejected. Admission/terminal uniqueness and matching
references prevent duplicate or mismatched event transitions through the API.
Connection closing rolls back uncommitted writes. A storage error never triggers
a permissive fallback. Errors expose only `AUDIT_UNAVAILABLE`.

## Outcomes and crash windows

| Situation | Report and behavior |
| --- | --- |
| Authorization blocks | `BLOCKED / AUTHORIZATION_BLOCKED`; zero invocations. |
| Blocked-event persistence fails | `BLOCKED / AUDIT_UNAVAILABLE`; zero invocations, original authorization reason retained. |
| Admission persistence fails | `BLOCKED / AUDIT_UNAVAILABLE`; zero invocations. |
| Handler returns and outcome commits | `SUCCEEDED / COMPLETED`, output returned to the trusted caller. |
| Handler raises an ordinary exception | `TOOL_FAILED / TOOL_EXCEPTION` after its failure event commits; exception text and output suppressed. |
| Handler returns deferred work | `TOOL_FAILED / UNSUPPORTED_TOOL_RESULT`; coroutine/generator is not driven. |
| Trusted handler signals missing acknowledgment | `OUTCOME_UNCERTAIN / ACKNOWLEDGMENT_MISSING`; output suppressed, reconcile with the receiver. |
| Post-invocation logging fails | `OUTCOME_UNCERTAIN / OUTCOME_AUDIT_FAILED`; output suppressed, no retry. |
| Handler raises a process-control exception | Best-effort interruption event, then re-raise the exception. |
| Process dies after admission | Admission may have no terminal event; invocation/completion cannot be inferred. |

A failed handler may already have produced side effects. A successful handler
may be followed by an audit failure. Even a commit can succeed before an
acknowledgment failure is observed; report uncertainty conservatively. Every call
is a fresh attempt, including repeated request IDs. There is no automatic retry,
request deduplication or exactly-once side-effect guarantee. Required approval
consumption, its event, and admission are atomic in Milestone 4; every grant is single-use.
After a process interruption, admission is the minimum durable evidence; a missing
terminal record means unknown outcome. SQLite durability assumes storage honors
sync requests. Use local trusted storage, not a shared/network filesystem.

## Confidentiality and redaction

Events contain only the schema version, generated event/attempt IDs, UTC timestamp,
fixed kind/decision/reason codes, and HMAC-SHA-256 references. Caller-controlled
request, principal/scope, tool/action/revision, resource, policy, and rule metadata
are projected into domain-separated references. Effective arguments are included
in the request reference but never persisted directly. No free-form metadata,
exception message, argument dump, credential, token, or tool output is accepted by
the event schema. Invalid requests can be logged with no request references.

The HMAC key is random, remains in memory, and is unique to each executor or shared approval authority.
References correlate within that executor's lifetime; they cannot reconstruct
requests or support cross-restart approval validation. They are diagnostics, not
capabilities. `export_jsonl()` validates stored events and serializes the closed
schema rather than exporting arbitrary raw database rows.

Audit files are neither encrypted nor tamper-proof. The host must protect database
directory/file permissions and manage disk capacity and retention. The SDK never
modifies system ACLs. Trusted host code can access handlers directly or deliberately
write misleading events; compromised host code/storage is outside the boundary.
`ExecutionResult.output` is intentionally absent from its repr but remains sensitive
data; explicit serialization of whole results by host applications can leak it.

Milestone 4 implements independent human approvals, exact-request/policy binding,
expiry, cancellation, rejection, and replay prevention. Its approved path commits
`APPROVAL_CONSUMED` and `ADMISSION` with the state update in one transaction.
Pending requests never invoke handlers. See [the approval protocol](approval-protocol.md).
