# Threat model: Milestones 1 through 4

Assets include authorization integrity, agent/scope identity, policy correctness,
resource targeting, and argument confidentiality. Attackers can control model
output and request data, including fabricated IDs and approval messages. Parser
inputs are treated defensively even when their source should be an administrator.

| Boundary | Control | Residual risk |
| --- | --- | --- |
| Request to host identity | Independent verifier; scope and identity comparison | A verifier that trusts claims compromises authorization |
| Request to registry | Exact ID/revision/action checks, strict schemas | Host registration and Python validators are trusted |
| Requested to effective resource | Pure resolver derives target from arguments | Resolver must capture all resource-relevant semantics |
| YAML to policy | Bounded restricted parser and strict immutable schema | Bounds are not OS resource quotas |
| Policy to decision | Default deny; denial/approval precedence; stable ordering | Overbroad valid policy grants excessive access |
| Arguments to evaluation | Deep copy/freeze and typed conditions | Upstream parsers may have discarded duplicate keys |
| Errors to caller | Sanitized loader errors and decision reason codes | Direct model error structures/dumps may expose values |
| Authorization to execution | One frozen effective snapshot; fresh internal authorization; trusted binding | Host code can still directly invoke tools outside the SDK |
| Admission to invocation | SQLite FULL synchronous commit before invoking | Crash after admission can leave execution unknown |
| Outcome to durable audit | Separate transaction; uncertain result on persistence failure | External effects and logging cannot commit atomically |
| Sensitive data to audit | Closed schema and keyed references; no raw input/output text | Trusted host can still leak data through separate logging |
| Journal to filesystem | Local transactional SQLite and bounded lock waits | Administrators can tamper; no encryption, ACL management, or retention |
| Agent to human approval | Separate verifier, explicit approver allowlist, scope and review-binding checks | Host authentication and review surface must be trustworthy |
| Approval to execution | Full request/policy/authority binding, expiry, fresh policy evaluation | Host must retire stale executors on policy changes |
| Concurrent replay | Conditional single-use consumption with audit/admission in one transaction | A crash can burn approval without completing the tool |
| Approval reference to storage | Random 256-bit reference; only hashes persisted | Host must protect references and memory snapshots from separate logging |

AEGIS is not a Python sandbox. Arbitrary code, direct tool access, process
modification, malicious validators/resolvers, and compromised host credentials are
outside the boundary. Prompt injection cannot manufacture trusted authentication,
but can still request or induce an operation permitted by an overbroad policy.

Request-ID idempotency, external resource race defenses, and isolation remain
unimplemented. Approval-required requests block until an independent authority
validates an exact, live human grant. Restart invalidates pending/approved grants;
there is no cross-process approval sharing. Each execute call is a fresh attempt; do not automatically
retry uncertain outcomes or tools that may have produced partial effects. The
execution adapter must enforce final target semantics, including tenant scope
and filesystem/network normalization where relevant. Async handlers and deferred
generator execution are unsupported; trusted tools must not launch uncontrolled
background work that outlives the guarded call.
