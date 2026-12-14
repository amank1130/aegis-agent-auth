<img src="docs/brand/aegis-faceted-owl.png" width="112" alt="AEGIS guardian owl with folded teal wings and a gold keyhole">

# Project AEGIS

**[Download the Windows desktop preview](https://github.com/amank1130/aegis-agent-auth/releases/tag/desktop-preview-2)** to approve a synthetic ticket export, inspect the receiver inbox, and try replaying the approval. Extract the ZIP and double-click Start-AEGIS.cmd on Windows x64. Python and Tk are included. [Watch the walkthrough](docs/desktop-preview.gif).

**AEGIS stands for Agent Execution Governance and Identity Safeguards.** It checks who is asking an AI tool to act, whether the action is allowed, and whether a person must approve it first.

AEGIS is a free, Apache-2.0 licensed authorization SDK for AI agent tools, written
for Python 3.12+. Its long-term vision includes protecting websites, APIs, AI
agents, sensitive data, and intellectual property against unauthorized activity.

This checkout implements **v0.1 Milestones 1 through 5**: strict request contracts,
restricted YAML policies, deterministic authorization, guarded synchronous tool
execution, durable redacted SQLite auditing, authenticated human approvals,
expiration, cancellation, and single-use replay protection. The local HTTP demo exposes the guarded workflow over loopback. Local
examples use synthetic tools only; production readiness has not been established.

## How to use AEGIS

[Verify signed deliveries and recover receipts](docs/receiver.md#phase-1--signed-operations)
with the opt-in Ed25519 connector. The command-line quickstart uses the shared-key
SQLite example. See [dependency management](docs/dependency-management.md) for CI setup.

**[Try the local approval test](docs/quickstart.md).** Watch the delivery count before approval, after approval, and after replay. [Tell us what happened or where you got stuck](https://github.com/amank1130/aegis-agent-auth/issues/1). Include your operating system, Python version, and the counts you saw.

From the checkout with an active Python 3.12+ virtual environment, run:

~~~sh
python -m pip install .
python examples/export_pilot.py
~~~

Enter `APPROVE` after reviewing the synthetic ticket. Expect zero deliveries
for the cross-tenant and pending requests, one after approval, and still one
after replay. In your application, the trusted host must route every send
through the guarded executor and control the receiver credentials.
[Step-by-step setup](docs/quickstart.md) · [Download the alpha wheel and checksum](https://github.com/amank1130/aegis-agent-auth/releases/tag/v0.1.0a3) · [Share quickstart feedback](https://github.com/amank1130/aegis-agent-auth/issues/1)

The [two-window browser demo](docs/http-demo.md#browser-review) lets you play the agent in one window and the human reviewer in the other:

```mermaid
sequenceDiagram
    accTitle: Approve and send a support ticket
    accDescr: The agent requests an export. A separate reviewer approves the exact ticket and recipient. Delivery happens only after the agent submits again and AEGIS checks the approval.
    participant A as Agent window
    participant G as AEGIS
    participant H as Reviewer window
    participant R as Receiver
    A->>G: Request export
    G-->>A: Pending review
    Note over R: 0 deliveries
    H->>G: Refresh and review ticket and recipient
    H->>G: Approve exact export
    Note over R: Still 0 deliveries
    A->>G: Send with approval
    G->>G: Check request and consume approval
    G->>R: Deliver approved ticket
    Note over R: 1 delivery
    A->>G: Send again with the same approval
    G-->>A: Block replay
    Note over R: Still 1 delivery
```

**Try changing the recipient after approval.** Click **Send with approval** and check the receiver. It stays empty. Restore the approved recipient and send again to see the single authorized delivery.

**Connect your own tool.** At the point where your app would call its send function, submit the request to the guarded executor. The [developer quickstart](docs/quickstart.md) shows where to register the function, connect sign-in, and define its rules.

[Run the customer export benchmark](docs/export-benchmark.md) to compare guarded and unguarded applications against an independent receiver.

[Compare AEGIS with an application-specific SQLite guard](trials/refund/README.md) on a local checkout refund.

## Decision contract

`PolicyEngine.evaluate(request, authentication=host_evidence)` returns a typed
`DecisionResult`. Rule order never changes the outcome:

1. Any matching `DENY` wins.
2. Otherwise any matching `REQUIRE_APPROVAL` wins.
3. Otherwise any matching `ALLOW` wins.
4. No match yields `DENY`.

`REQUIRE_APPROVAL` is a conditional grant that blocks until a separately
authenticated, allowlisted human approves the exact effective request. Without a
configured approval authority it always blocks. A standalone `ALLOW` result is
informational. `GuardedExecutor` freshly authorizes every attempt and never trusts
a caller decision, claimed approval, or LLM message as authority.

The engine never invokes tools. The original `ToolRegistry` stores argument
schemas and pure resource resolvers. `ExecutableToolRegistry` additionally binds
those contracts to trusted implementations through `ToolBinding`. Request validation,
host identity verification, audience checking, registration checks, argument
validation/default expansion, and resource consistency checks precede rule matching.

## Work from another computer

Clone the public repository and create an environment on each computer:

```powershell
git clone https://github.com/amank1130/aegis-agent-auth.git
cd aegis-agent-auth
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
$env:PYTHONPATH = "$PWD\src"
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -t . -v
```

Python 3.13 or newer also satisfies the package requirement; select an installed
Python 3.12+ interpreter when creating the environment. Installing dependencies
uses network access. On macOS/Linux, use `python3 -m venv .venv` and the interpreter
at `.venv/bin/python`.

Before starting work, run `git pull --ff-only`. Save changes with `git add`,
`git commit`, and `git push` before switching computers. Virtual environments,
credentials, local audit databases, and verification artifacts are excluded from
Git. Pending approvals are local to the running authority and do not transfer
between computers or survive restarts.

## Local use

Runtime requirements are Python 3.12+, Pydantic 2.12.5 or later within v2, and
PyYAML 6.0.2 or later within v6. No network access occurs during normal library use
or tests. Dependency resolution/install commands can access package indexes;
run them only in an environment where installation is authorized.

If those dependencies are already available, run directly from the checkout:

```powershell
$env:PYTHONPATH = "$PWD\src"
python -B examples/evaluate_policy.py
python -B examples/guarded_execution.py
python -B examples/approval_workflow.py
python -B -m unittest discover -s tests -t . -v
```

On POSIX shells, use `PYTHONPATH=src python -B examples/evaluate_policy.py` and
`PYTHONPATH=src python -B -m unittest discover -s tests -t . -v`.

The decision-only example prints `ALLOW / EXPLICIT_ALLOW` for a host-authenticated request and
`DENY / UNVERIFIED_IDENTITY` without trusted authentication evidence. It reads a
local sample policy and does not read any target document or execute a tool.

The guarded example invokes a synthetic function only for the authenticated
allowed request, blocks unauthenticated and approval-required requests, and writes
`.verification/example-audit.sqlite3` within the workspace. Repeated runs append
new attempts; they do not delete previous records.

The approval example uses separate in-memory agent and human authentication
fixtures. It creates a pending request, supplies a trusted human action, executes
one synthetic tool, and blocks replay. It writes only a workspace audit database
and never prints approval references. These fixtures are not production identity
providers or a web approval UI.

For an installation in a separately prepared environment, the package supports
`python -m pip install -e .` and optional development dependencies via
`python -m pip install -e '.[dev]'`. These commands are not required to run the
source-tree tests when runtime dependencies are present.

## Host integration contract

Implement `IdentityVerifier.verify(authentication)` in the trusted host. It must
authenticate evidence from the host's trusted channel and return `AgentIdentity`
or `None`. It must not echo the request's agent ID, accept an `approved` flag,
or interpret model-generated text as authentication. Without a verifier, every
request is denied. Claimed agent ID and scope must equal the verified identity.

Each `ToolSpec` requires an ID, revision, supported actions, a `ToolArguments`
subclass, and a pure `ResourceResolver`. The resolver derives a `Resource` from
effective arguments and the verified identity. A discrepancy with the requested
resource denies the request. Tool schemas and validators are trusted host code;
they must have no external side effects and must not silently coerce inputs.

`AuthorizationContext` requires request ID, audience, agent identity/scope, tool
ID/revision, action, resource kind/identifier, and arguments. Models are strict,
frozen, and reject unknown fields. Arguments are deeply detached and immutable;
exports produce fresh mutable copies. Defaults from the registered argument
schema are validated and included before policy matching.

Argument values support objects, arrays, strings, booleans, null, and signed
64-bit integers. Floats, bytes, arbitrary Python objects, and non-string mapping
keys are rejected. The engine revalidates typed model instances as well as dicts.
Transport adapters must reject duplicate JSON keys before converting to dicts;
information discarded by an upstream parser cannot be recovered by the SDK.

## Policy example

```yaml
schema_version: 1
policy_id: read-only
default: DENY
rules:
  - id: read-public
    effect: ALLOW
    match:
      agents: [reader]
      scopes: [demo]
      tools: [documents]
      actions: [read]
      resource_kinds: [document]
      resources: [public]
    conditions:
      - path: /mode
        operator: eq
        value: read
```

Every selector is required. Matching uses exact, case-sensitive values, or a
quoted whole-field wildcard (`["*"]`). Conditions are ANDed and use typed scalar
equality or membership at JSON Pointer paths. Missing paths do not match null;
booleans do not equal integers. See [the policy reference](docs/policy-reference.md)
for syntax and limits.

`load_policy(str_or_bytes)` reads no files itself. It raises a sanitized
`PolicyValidationError` on malformed input; there is no permissive fallback.
Keep policy-load failure fatal to application readiness. Reloading and policy
lifecycle management are outside this milestone.

## Guarded execution and auditing

Configure a `ToolBinding(contract, implementation)` for each trusted handler,
place those bindings in an `ExecutableToolRegistry`, and construct a
`GuardedExecutor` with the policy, registry, identity verifier, audience, and a
`SQLiteAuditJournal` at a trusted local filesystem path. The journal's parent
directory must already exist. See `examples/guarded_execution.py` for a full example.

Handlers accept one `AuthorizationContext`. Its arguments include validated
defaults and are deeply frozen. The executor authorizes that same effective
snapshot, commits an `ADMISSION` event, then invokes the bound handler exactly
once for that attempt. It never re-prepares arguments between decision and use.
Async/generator handlers are unsupported and rejected during registration.

| Status | Meaning |
| --- | --- |
| `BLOCKED` | The tool was not invoked. Inspect authorization and execution reason codes. |
| `SUCCEEDED` | The handler returned normally and its outcome event committed. Output is returned to the trusted caller. |
| `TOOL_FAILED` | The handler raised an ordinary exception or returned unsupported deferred work. An outcome event committed; effects may already exist. |
| `OUTCOME_UNCERTAIN` | The handler was invoked and its effect could not be confirmed, or outcome persistence failed. Output is suppressed; do not retry automatically. |

`KeyboardInterrupt`, `SystemExit`, and other process-control exceptions are
re-raised after a best-effort interruption event. An admission without a terminal
event means the outcome is unknown, including a crash before invocation. The
journal and a tool's side effects are not one atomic transaction. Each execute
call is a new attempt, even with the same request ID; request-ID deduplication and
exactly-once side effects are not provided.

Audit records use a closed schema: generated event/attempt IDs, UTC timestamps,
safe decision/reason codes, and HMAC references for request, identity, scope,
tool/action, resource, policy, and rule metadata. No caller-controlled text is
persisted. References include effective arguments but reveal no raw values; keys
are ephemeral per executor or shared approval authority and are never stored in the journal. Arguments,
credentials, tokens, exception messages, and tool outputs are never logged.
`export_jsonl()` exports validated structured records. Output objects returned
to trusted callers remain sensitive and must not be logged as whole results.

SQLite uses a rollback journal and `synchronous=FULL`. Approval state transitions
and their lifecycle events commit together; consumption and execution admission
share one transaction. Ordinary execution events use separate transactions.
Admission persistence errors fail closed. Storage administrators and the local
filesystem remain trusted; the journal is neither encrypted nor tamper-proof.
See [execution and audit semantics](docs/execution-and-audit.md).

## Authenticated approvals

Configure `ApprovalAuthority` with the same journal and audience as the executor,
an independent `ApproverVerifier`, and an explicit frozen set of allowed
`ApproverIdentity` values. Pass it as `approval_authority=` to `GuardedExecutor`.

An approval-required attempt returns `BLOCKED / APPROVAL_PENDING` with an opaque
`approval_reference`. A host-authenticated human obtains a frozen `ApprovalReview`
using `authority.review`; the trusted host presents its exact operation and calls
`approve`, `reject`, or `cancel` with that review's `expected_binding`. Agent
identity claims, reference possession, and model-generated approval text confer
no human authority.

Approved execution supplies the reference separately through
`executor.execute(..., approval_reference=reference)`. Fresh policy evaluation,
request binding, namespace, state, and expiration must all pass. Explicit denial
always wins. Consumption, its lifecycle event, and admission commit atomically
before invocation. A consumed reference never works again, even after tool errors
or uncertain outcome logging. Successful results set `approval_used=True` while
retaining the policy's original `REQUIRE_APPROVAL` decision for clarity.

References contain 256 random bits and are stored only as hashes. Binding covers
verified agent/scope, audience, request ID, tool/revision, action, resource, all
effective immutable arguments, policy digest, and authority instance. TTL starts
when pending, defaults to five minutes, and cannot exceed one hour. Restart
invalidates outstanding grants; raw review snapshots and keys are memory-only.
The journal adds schema version 2 without deleting historical audit events.

See [the approval protocol](docs/approval-protocol.md) for state transitions,
scope checks, expiration clocks, cancellation races, crash windows, policy
lifecycle requirements, and safe host integration.

## Layout and next work

- `src/aegis/`: contracts, registries, policy engine, executor, approval authority, and audit journal.
- `tests/unit/`: model, parser, registry, authorization, execution, and audit tests.
- `examples/`: local decision-only and guarded synthetic examples and policy.
- `docs/`: policy semantics and trust boundaries.

Run the [local FastAPI demo](docs/http-demo.md) to try the agent and human workflows.

See [SECURITY.md](SECURITY.md) before integration and
[CONTRIBUTING.md](CONTRIBUTING.md) for development checks.

## Verify a policy change

From an installed checkout, run:

~~~sh
aegis verify examples/policies/export.yaml examples/export-cases.json
~~~

Each JSON case names an operation, supplies a synthetic effective request
(including defaults), and declares its expected decision. The CLI uses the SDK's
policy matcher and prints the case name, expected and actual decisions, reason,
and matching rule IDs. Exit code 0 means all cases passed, 1 means a decision
changed, and 2 means verification could not complete. Use synthetic, non-sensitive
case names and rule IDs because CI prints them.

The checked-in suite requires approval for an external customer export and denies
a cross-tenant export. Changing the external rule to ALLOW fails the CI command.
Review expectation changes alongside policy changes. These fixtures exercise
policy matching only. Host authentication, argument preparation, approval and
tool invocation are covered by the separate SDK tests.

## Controlled customer export pilot

Run `python examples/export_pilot.py` from an installed checkout. Inspect the
tenant, ticket, recipient, full synthetic content and its SHA-256 digest before
typing APPROVE. The example reports the records actually committed by the local
receiver. It uses temporary databases and private subprocess pipes.

The trusted host resolves the ticket against its synthetic catalog and checks the
policy before dispatch. The SDK binds the effective arguments and tool revision
to the review. Only the delivery subprocess creates the per-delivery credential.
Its receiver inherits a verifier and accepts the credential through its private
input pipe. The agent has only the submission interface. This fixture assumes a
trusted host, launcher, Python installation and OS account. Running arbitrary
agent code under the same account would require additional OS isolation.
The receiver database deliberately contains synthetic delivered content and is
separate from the redacted AEGIS audit journal.

If the receiver commits but its acknowledgment is lost, the handler signals
`ToolOutcomeUnknown`. The executor suppresses output, reports OUTCOME_UNCERTAIN
and records ACKNOWLEDGMENT_MISSING when audit persistence succeeds. The grant
stays consumed. Reconcile with the receiver before initiating another export.

### Task export limits

The trusted host gives the pilot an approval authority configured with a
`TaskBudget(task_id=<host UUID>, scope="tenant-a", limit=3)`. Each approved
admission spends one slot, even if the same ticket is submitted again with a
fresh approval. Reviewers see the task alongside the effective request. Grants
are bound to the task and issuing authority. The budgeted executor blocks direct
ALLOW decisions and checks the authenticated tenant before issuing a grant.

Separate authorities for the same task share the balance through the same SQLite
journal. To resume a task after restart, the host must reuse its UUID, journal,
scope, audience, and limit. Changing the persisted configuration is rejected.
The example starts a new task by default. Only trusted host code may assign task
IDs or select executors; issuing a new task or using a different database creates
a separate budget.

The conditional debit, approval consumption, and admission event commit together.
A failed admission transaction preserves the slot and grant. Once admitted, an
export spends its slot even if the receiver acknowledgment is lost or the process
crashes before delivery. An exhausted task reports `BUDGET_EXHAUSTED` through
`ExecutionResult.approval_reason`. No slot is reserved by a pending approval.

### Revoke a running task

On the trusted operator surface, call
`authority.revoke_task(authentication=operator_evidence)` on the authority for
the selected task. The host verifier must authenticate an allowlisted approver in
the task's tenant. Treat only `ApprovalCode.TASK_REVOKED` as confirmation. The
operation is permanent and repeatable. A storage error requires verification or
retry of the revocation before telling the operator the task has stopped.

The journal commits the revocation marker and redacted TASK_REVOKED event
together. The commit is the cutoff for new admissions across authorities using
that task and journal. Waiting approvals cannot execute, and new grants cannot
be created or approved. A delivery admitted earlier can finish afterward.
Use journal sequence and task_ref to correlate the cutoff with admissions.
Restarting with the same task UUID preserves the stop. The host must prevent
agents from assigning replacement task IDs or switching journals.

### Inspect the journal after a task stops

~~~sh
aegis task inspect --journal audit.sqlite3 --task-id <host-issued-uuid>
~~~

The command opens an existing local SQLite file read-only and prints a JSON
snapshot. Check `state`, `remaining_slots`, and `revocation_sequence`, then
follow each generated attempt ID through `events` in journal sequence order.
`admitted_attempts` marks an admission with no recorded outcome, an interruption,
or a missing acknowledgment as UNCERTAIN. An in-flight attempt can acquire a
terminal event in a later snapshot. HANDLER_COMPLETED records the handler's
report; independently reconcile uncertain deliveries with the receiver.
HANDLER_FAILED may also have partial effects.

Only events recorded with the selected task reference appear. Older untagged
events cannot be attributed, so recorded_admissions counts visible admissions
and cannot establish historical lifetime spending. The command needs local
journal read permission. Unknown tasks and inspection errors exit with code 2.

### Receiver receipts

Register a trusted connector with `ToolBinding(spec, handler, require_receipt=True)`
when the host needs to distinguish delivery, queue acceptance and refusal. Existing
bindings keep their handler-completion semantics. The handler returns a
`ConnectorReceipt` using the operation ID acknowledged by the receiver. It should
confirm that the response belongs to the authorized operation before translating
the receiver's status. A confirmed or queued receipt requires a provider reference.
The executor returns a keyed digest of that reference and suppresses the raw output.

A refusal code is appropriate only when the receiver guarantees that it rejected
the operation before applying an effect. A timeout, unexpected exception, malformed
receipt, mismatched operation ID or failed terminal audit write leaves the outcome
uncertain. Preserve the operation ID and query the receiver through a trusted
read-only channel before considering a retry. AEGIS cannot independently verify
a dishonest connector, guarantee receiver-side idempotency or make the receiver
and audit journal commit atomically. Hosts should assign unique operation IDs.

The local ntfy trial uses a synthetic receipt-aware HTTP receiver and a direct
transport inside the approved handler because the upstream backend discards the
response. Its confirmation covers receipt at that endpoint. Set
`AEGIS_TRIAL_RECEIPT_CASES=1` when running the guarded trial to exercise queue
acceptance, pre-effect refusal and a mismatched acknowledgment after delivery.
The refund trial uses committed SQLite postings to reconcile an operation after restart.

On one Windows host (Python 3.13.14), the approved refund workflow median over
10 rounds changed from 51.828 to 53.141 ms. The guarded ntfy workflow median over
five fresh processes changed from 2296 to 2483 ms, including startup and shutdown.
The ntfy host adapter grew from 130 to 148 lines and the refund adapter from 119
to 138 lines. These small end-to-end samples cannot isolate SDK overhead.

### Confidential document vault trial

Run `python -m unittest -v tests.unit.test_document_vault` from the repository
with the SDK installed. The local fixture holds a public handbook, a confidential
design memo and a restricted collection index. An authenticated analyst can read
a host-reviewed summary. To export a document, a trusted reviewer approves its
identifier, SHA-256 content version and destination. The connector checks the
version against the immutable bytes immediately before delivery.

The tests inspect both in-memory destination inboxes, including after approval
replay, and check the SQLite journal for the planted secret. This trial assumes
the host controls vault access and approves the summary text independently.
It does not scan arbitrary generated summaries or restrict a recipient's use of
bytes that have already been delivered.

### Try the private preview outside this repository

From the private GitHub Releases page download the wheel and `vault-preview.zip`
for `v0.1.0a2` into a new empty folder. With Python 3.12+ on Windows, run these
commands from that folder. Installation needs access to the runtime dependencies.

~~~powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install .\aegis_agent_auth-0.1.0a2-py3-none-any.whl
.\.venv\Scripts\python -m zipfile -e vault-preview.zip app
.\.venv\Scripts\python -I app/verify.py
~~~

On Linux or macOS use `.venv/bin/python` for the three interpreter commands
after creating the environment. Expect five passing tests. The destination-binding test inspects
both inboxes after changed requests and replay. Open
`app/tests/unit/test_document_vault.py` to see the exact bytes expected.
The host supplies synthetic identities, released summaries and destination routing.
The SDK supplies authorization, single-use approval and audit persistence.

### Document edits after approval

Run `python -m unittest -v tests.unit.test_versioned_vault` with the SDK installed
from this source tree. The trusted local fixture saves a replacement after approval
and submits the original request. The connector reads the approved content version
and checks the digest of the exact bytes sent to the receiver. If unavailable, it
returns `VERSION_UNAVAILABLE` before dispatch. After a simulated lost acknowledgment,
a fresh worker opens the receiver database read-only and checks the operation ID,
destination and bytes. The fixtures use host-controlled storage and synthetic data.
This trial covers receiver restart; it does not simulate a power failure.

For a first developer evaluation, follow [the sandbox integration exercise](docs/preview-evaluation.md). It is also included in the downloadable demo.

### Proprietary pricing service trial

Run `python -m unittest -v tests.unit.test_proprietary_pricing` with the SDK
installed. The synthetic buyer may request a quote for 1–50 units. AEGIS
validates the session, action, account and arguments. The host connector
reserves a slot for that verified account in SQLite before computing the price.
Only the currency and final price are returned on success. The five-slot cap
is cumulative across host instances using the same database. A crash after
reservation may spend a slot. The audit records connector completion even for
a budget refusal; the caller receives the explicit host-level refusal.

The pricing example returns `audit_unavailable` if audit persistence blocks
admission. That attempt spends no slot. If the connector ran but its outcome
could not be journaled, the caller receives `outcome_uncertain` with no price.
Retry the exact quote with the same operation ID and current authentication.
The host checks authorization and current order ownership before consulting its
SQLite receipt. A completed receipt returns the original price without a new
debit. A different customer, order, product or quantity cannot reuse it.

The buyer and customer debits commit with the initial receipt. An interruption
before the price is saved leaves `operation_unresolved`. This can also occur
while the first caller is still pricing. A later identical retry can recover
a completed receipt. A persistently unresolved operation requires host
reconciliation. Generating a new operation ID requests a new quote and can
spend another slot. Receipt recovery covers exact quotes created after this
feature was enabled. Protect the local usage database: it stores quoted totals.

The test measures the cost to ordinary users: five of six valid sequential
requests succeed; the sixth is refused. Eight concurrent valid requests
share five slots. Formula, cost-table and debug requests return no private
fields. This example assumes trusted server-side code and storage. Its simple
synthetic pricing curve may be inferred from a few valid quotes. The trial
measures disclosure and query volume, not resistance to formula reconstruction,
multiple accounts or inspection of software distributed to customers.

### Pricing disclosure and checkout trade-off

Run `python -m examples.quote_tradeoff` from the checkout with AEGIS installed.
One synthetic buyer browses four product/quantity pairs, then checks out four
different orders. Both workflows have five exact-price slots. In the order-bound
workflow browsing returns public catalog estimates without spending a slot.
Only host-provisioned orders matching the verified account, product and quantity
qualify for exact pricing. The trial trusts host provisioning and allows repeat
reads of a matching order subject to the budget.

| Workflow | Exact predictions after browsing (92 unseen orders) | Mean absolute error | Completed synthetic checkouts | Exact predictions after checkout |
| --- | ---: | ---: | ---: | ---: |
| Exact on demand | 92 | 0 cents | 1 of 4 | 92 |
| Estimates plus verified orders | 0 | 224.17 cents | 4 of 4 | 92 |

The evaluator fits a line per product from visible responses, preferring exact
observations once two distinct exact quantities are available. Ground-truth
prices are available to the evaluator for scoring and to the synthetic checkout
receiver for validating the quoted total. Checkout counts come from committed
receiver records. [Machine-readable results](docs/benchmark-results/pricing-tradeoff.json).
The catalog workflow delayed exact inference
until checkout and preserved capacity for legitimate orders. With two exact
observations per product, the evaluator reproduced the entire synthetic curve.
These are deterministic results for one buyer, one workload and one linear
pricing model. They do not establish real-world confidentiality or adoption.

### Quotes pooled across verified accounts

Run `python -m examples.pooled_pricing`. Each workflow sees the same four catalog
estimates and submits the same 20 legitimate orders. The evaluator pools visible
quotes across buyers and predicts 76 product/quantity pairs excluded from all
requests. It uses catalog estimates until two exact quantities are available per
product, then interpolates or extrapolates from adjacent exact observations.
The tiered fixture applies marginal discounts above 16 and 31 units.

| Exact-quote allocation | Completed orders | Linear exact predictions / mean error | Tiered exact predictions / mean error |
| --- | ---: | ---: | ---: |
| One buyer with five | 5/20 | 76/76 · 0¢ | 18/76 · 378.14¢ |
| Four buyers with 2, 1, 1, 1 | 5/20 | 76/76 · 0¢ | 18/76 · 378.14¢ |
| Four buyers with five each | 20/20 | 76/76 · 0¢ | 59/76 · 5.41¢ |

The fixed allocation gives the four buyers the same first five exact quotes as
the single buyer. It simulates an aggregate limit using preallocated slots.
In every four-buyer run, presenting another buyer's order yielded zero exact
quotes and zero calls to the pricing engine. Buyers could still share prices
from their own orders. These deterministic results depend on the order sequence,
pricing curves and predictor. The report records the metrics after each attempt.
[Benchmark results](docs/benchmark-results/pooled-pricing.json).

### Shared quote budgets under uneven demand

The synthetic host can assign buyers to a customer at startup. SQLite stores
the assignment and both balances. Before an exact price is computed, the host
commits both debits in one transaction. Catalog estimates remain available when
either balance reaches zero. A crash after reservation can spend both slots.
Balances persist across restarts and have no automatic refill.

Run `python -m examples.shared_pricing` to replay the same 20 orders and 76
held-out prices with demand split 17/1/1/1. Fixed allocations and dynamic
sharing each provision six slots. Dynamic sharing also caps each buyer at five.

| Allocation | Completed orders | Exact tiered predictions | Tiered mean absolute error |
| --- | ---: | ---: | ---: |
| Fixed buyer slots (2/2/1/1) | 5/20 | 7/76 | 230.75 cents |
| Six shared customer slots | 6/20 | 17/76 | 276.86 cents |
| Five per buyer | 8/20 | 39/76 | 148.54 cents |

All three allocations yielded 76/76 exact predictions and zero mean error for
linear pricing. For tiered pricing the identity of the orders receiving quotes
changed both prediction metrics. First-come allocation recovered one unused slot
but gave no buyer a guaranteed share. [Per-attempt results](docs/benchmark-results/shared-pricing.json).
