# Security policy

## Current support status

This repository is a pre-release implementation of AEGIS v0.1 Milestones 1 through 4.
Only the current source tree is maintained; no supported production release or
security-response SLA has been established. Python 3.12+ is required. Actual
verification environments and any unexecuted checks are recorded in
[docs/verification.md](docs/verification.md).

## Reporting a vulnerability

A private reporting channel and maintainer contact have not yet been configured.
Before publishing or accepting real deployments, maintainers must establish and
document that channel. Do not post credentials, sensitive policies, exploit data
from real systems, or confidential vulnerability details in a public issue.
Use a repository host's private vulnerability-reporting facility only after
maintainers explicitly enable it.

## Trust boundaries

Treat model output, requested arguments, claimed identity, resource names, and
approval-like messages as untrusted. The host owns authentication, verifier
configuration, tool registration, resource resolution, and policy distribution.
Policies are configuration supplied by trusted administrators, but their parser
still rejects unsafe constructs and bounds resource consumption.

The verifier must authenticate evidence independently of request claims. The
engine compares the verified ID and scope with the claimed identity. Authentication
evidence must come from a host-controlled channel, not from an agent-generated
request body. The included in-memory verifier is an example fixture, not a
production identity provider.

Tool schemas, validators, and resource resolvers are trusted Python code and must
be pure. They run during request preparation; a malicious implementation can
perform arbitrary actions. AEGIS cannot protect against malicious code in the
same interpreter, monkeypatching, direct tool access, a compromised host, or
compromised host credentials.

## Fail-closed behavior

- Missing policy fields, unsafe syntax, duplicate keys, unknown fields, and
  exceeded parser limits raise `PolicyValidationError`.
- No identity verifier, failed authentication, identity/scope mismatch, wrong
  audience, unknown registration, invalid arguments, and resource mismatch deny.
- Unmatched requests deny; explicit denial overrides approval and allowance.
- Unexpected evaluation exceptions return `DENY / INTERNAL_ERROR` with no raw
  exception message. Applications must treat this as an operational failure.
- Unknown request fields such as `approved`, `role`, and `verified` are rejected.
- The guarded executor authorizes a single prepared, immutable request and commits
  admission before invoking the registered handler. Caller-supplied decisions are
  never accepted as authority. Approval-required requests block unless an independent
  authority validates and consumes the exact authenticated request's human approval.
- Failed admission persistence blocks invocation. Failed outcome persistence
  reports `OUTCOME_UNCERTAIN`, suppresses output, and never retries the tool.

The loader's errors and engine result codes omit raw inputs. Pydantic exceptions
from direct model construction are not an audit interface: do not log their
`.errors()` data or request/model dumps, which can contain secrets.

## Current limitations

A credential vault, isolation, production authentication providers, and a FastAPI
service remain absent. The host must supply independent human authentication and
protect the authority object and approver credentials from agents.
A standalone `ALLOW` is only a policy result. Use guarded execution for invocation;
the host must prevent agents from directly accessing registered handlers or secrets.

Audit events store safe codes and keyed references rather than raw identifiers,
arguments, credentials, outputs, or exception text. Reference keys are ephemeral
per executor or authority, so cross-restart correlation and later request reconstruction are
not supported. The HMAC reference is a diagnostic, not an approval capability.
No secret detection heuristic is relied upon. SQLite files are not encrypted or
tamper-evident; the host must protect their parent directory and file permissions.
The SDK does not change operating-system ACLs, rotate logs, or enforce retention.

Approval references are 256-bit random values stored only as hashes. Human
review/actions require a separate verified and allowlisted approver in the same
scope. Binding covers the complete effective request, request ID, audience, tool
revision, policy digest, and authority namespace. SQLite consumption, consumption
audit, and admission form one transaction. Rejection, cancellation, expiration,
and consumption are terminal. Failed tools or logging never rearm a grant.

Approval keys and frozen review snapshots are memory-only. Restart/replacing the
authority invalidates outstanding grants. Independent processes cannot share
approvals. TTL uses wall and monotonic deadlines, checked under the write lock;
it limits admission rather than time spent executing. Cancellation after admission
cannot undo or stop a tool. External approver-account revocation does not cancel
existing grants; cancel them or retire the authority. See
[the approval protocol](docs/approval-protocol.md).

A committed admission guarantees permission to attempt a call, not completion.
Crashes before/after invocation may leave an admission without a terminal record.
An exception can follow partial tool effects. Do not retry uncertain/failed
operations automatically. Request IDs are not idempotency keys; every execute call
gets a fresh attempt ID and authorization. Process interruptions are re-raised
after best-effort outcome logging. Durability depends on SQLite, the filesystem,
and storage honoring synchronization; network/shared database files are unsupported.

The host must stop startup when policy loading fails and must provide a coherent
policy lifecycle. Policies are immutable snapshots with no automatic reload.
Retire old executors and their authority when changing policy; a new executor
does not disable old trusted host objects. Every approval-bearing attempt freshly
evaluates its configured policy, and any policy digest change invalidates its grant.
Tool implementations must enforce filesystem, URL, symlink, DNS,
tenant, and remote resource semantics when applicable. Opaque identifier matching
does not resolve those semantics or prevent resource races.

Input limits reduce parser and request resource abuse but do not provide a
process-level CPU/memory quota. Upstream transports must bound raw body sizes and
reject duplicate JSON keys. A valid but overbroad policy can authorize harmful
behavior. Policy review and host isolation remain necessary.

Dependency constraints are compatibility ranges, not a reviewed reproducible
lockfile. See the verification report for completed checks and outstanding
dependency auditing, cross-platform, packaging, and runtime-matrix work.
