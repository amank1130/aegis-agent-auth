# Milestone 4 verification

Final verification date: 2026-10-28. Scope: authenticated approvals, exact-request
binding, expiration/rejection/cancellation, single-use consumption, and approval
lifecycle auditing. No FastAPI demonstration or production integration was added.

## Review and preservation

Before implementation, the existing Milestones 1–3 code, trust boundaries, journal,
executor, policy engine, and tests were reviewed. Baseline verification passed:
129 tests, Ruff, and strict mypy. All original test files remain unchanged. The
expanded suite adds 68 tests, for a total of 197.

The original deny-by-default engine, immutable request preparation, separate host
identity verification, restricted policy parser, committed pre-invocation admission,
redacted auditing, and uncertain-outcome semantics remain intact. Executors with
no approval authority still block approval-required operations.

## Exact final results

| Check | Result |
| --- | --- |
| Python 3.13.14 source-tree regression | PASS: 197 tests, 0 failures, 0 errors, 0 skips. |
| Python 3.14.6 source-tree regression | PASS: 197 tests, 0 failures, 0 errors, 0 skips. |
| Regression against the built wheel | PASS: 197 tests, 0 failures, 0 errors, 0 skips; SDK imported directly from the wheel archive on Python 3.13.14. |
| Ruff lint | PASS: `ruff check .`. |
| Ruff formatting | PASS: `ruff format --check .`, 33 project Python files. |
| Strict mypy | PASS: no issues in 17 source files, configured Python 3.12 target. |
| Python 3.12 grammar | PASS: all 33 project Python files; this is not a Python 3.12 runtime test. |
| Wheel and source-distribution builds | PASS: setuptools backend builds, with archive contents inspected. |
| Wheel source integrity | PASS: every packaged runtime Python file and typing marker matches the source tree; Apache license included. |
| Source-distribution contents | PASS: approval source, protocol, tests, examples, README, SECURITY, and CONTRIBUTING included; environments/caches excluded. |
| Package metadata | PASS: TOML parses; runtime dependencies remain Pydantic and PyYAML. |
| Installed dependency consistency | PASS: offline `uv pip check` in primary and secondary verification environments, 10 and 14 packages respectively. |
| All three local examples | PASS: decision-only, ordinary guarded execution, and authenticated synthetic approval/replay rejection. |
| Local documentation links | PASS: every local Markdown target resolves. |
| Database migration | PASS: existing schema-1 event data survives additive schema-2 initialization. |

All regression runs used `-B -W error::ResourceWarning`; final runs emitted no
database-resource warnings. No new dependency installation, network access,
system-setting change, or deletion of preexisting project files occurred.

## Reproducible checks

Existing primary environment: CPython 3.13.14, Pydantic 2.12.5, PyYAML 6.0.2,
SQLite 3.53.1, Ruff 0.15.20, setuptools 84.0.0. Secondary environment:
CPython 3.14.6, Pydantic 2.13.4, PyYAML 6.0.3, mypy 2.1.0, PyYAML stubs
6.0.12.20250516. These environments were established in Milestone 3.

```powershell
$env:PYTHONPATH = "$PWD\src"
.venv\Scripts\python.exe -B -W error::ResourceWarning -m unittest discover -s tests -t . -q
.venv\verification\Scripts\python.exe -B -W error::ResourceWarning -m unittest discover -s tests -t . -q
.venv\Scripts\ruff.exe check .
.venv\Scripts\ruff.exe format --check .
.venv\verification\Scripts\python.exe -B -m mypy --cache-dir .verification/mypy-cache
.venv\Scripts\python.exe -B examples/evaluate_policy.py
.venv\Scripts\python.exe -B examples/guarded_execution.py
.venv\Scripts\python.exe -B examples/approval_workflow.py
```

Wheel/sdist builds use `setuptools.build_meta.build_wheel` and `build_sdist`,
writing to `.verification/milestone4-dist`. This preserves Milestone 3 artifacts.
The wheel regression sets `PYTHONPATH` to the built `.whl` file, asserts that
`aegis.__file__` points into that archive, and discovers the checkout's tests.
It imports the packaged SDK without installing or changing packages. A fresh
installed-wheel check was not performed in this milestone; installation approval
was requested, and the non-installing archive regression provides package runtime
verification without depending on that permission.

The synthetic approval example produced:

```text
pending: BLOCKED APPROVAL_PENDING
human action: APPROVED
execution: SUCCEEDED approval_used: True
replay: BLOCKED APPROVAL_CONSUMED
```

## Security evidence

Tests cover forged references, approval-like LLM messages, agent credentials
presented as human evidence, wrong approver type/allowlist/scope, swapped review
bindings, unknown references, and expired/rejected/cancelled/consumed states.
Alterations to request ID, authenticated identity/scope, audience, registered tool,
revision, action, resource, nested arguments, effective defaults, and policy digest
all block. Explicit denial overrides a valid prior approval.

Eight simultaneous submissions through separate executors sharing an authority
produce exactly one invocation and one consumption/admission pair. Cancellation
and consumption have one terminal winner. Failed state/audit/commit writes roll
back together; a second database connection sees consumption and admission before
the synthetic handler is entered. Ambiguous commit acknowledgments do not invoke
tools. Post-invocation failures and interruptions never rearm a reference.

Expiration checks use wall and monotonic time under the SQLite write lock and
again before consumption updates. Tests cover exact expiry, clock rollback,
expiration during binding work, failed expiry auditing, and safe capacity reclaim.
Raw references, argument sentinels, approver identifiers, credentials, and tool
exception text do not appear in exported events or SQLite bytes. Manually editing
a pending database row to approved does not supply the authority's in-memory proof
of a successful human action.

The first expansion passed 184 tests. While adding more fault cases, a newly added
test initially lacked an `AuditPersistenceError` import; that test-fixture error
was corrected. Final 197-test runs pass. Ruff formatting/import and test-closure
findings were corrected; strict mypy is enabled without relaxing its configuration.

## Files changed

New files:

- `src/aegis/approval/__init__.py`, `binding.py`, `models.py`, `service.py`.
- `tests/approval_support.py`, `tests/unit/test_approval_authority.py`,
  `tests/unit/test_approved_execution.py`.
- `examples/approval_workflow.py`.
- `docs/approval-protocol.md`, `docs/verification-milestone4.md`.

Updated files:

- `src/aegis/executor.py`, `src/aegis/audit/events.py`,
  `src/aegis/audit/journal.py`, `src/aegis/__init__.py`.
- `README.md`, `SECURITY.md`, `CONTRIBUTING.md`.
- `docs/architecture.md`, `docs/threat-model.md`, `docs/execution-and-audit.md`,
  `docs/policy-reference.md`, `docs/verification.md`.

No original test file, runtime dependency declaration, or policy-parser/evaluator
source was changed. Existing verification reports remain as historical evidence.

## Remaining limits and unperformed checks

All ten Milestone 4 functional requirements are implemented. Host code, verifiers,
human review surfaces, schemas, resolvers, handlers, and storage administrators
remain trusted. The SDK is not a sandbox. SQLite is not encrypted or tamper-evident.
There is no production identity provider, distributed approval authority, live
policy reload, or FastAPI demonstration.

Approval snapshots and keys are memory-only; restart invalidates active grants.
Hosts must retire old executors/authorities when policy changes. Existing grants
must be cancelled or their authority retired when approver access is revoked.
Expiry limits admission, not in-flight execution. Cancellation cannot undo an
already admitted operation. Crashes or lost commit acknowledgments can burn a
grant without a confirmed invocation; partial external effects cannot be rolled
back atomically with SQLite. Request IDs are not global idempotency keys.

Pending capacity is bounded and expired slots are reclaimed lazily. History,
disk quotas, rate limits, retention, ACLs, and protection from external resource
races remain host responsibilities. Reading/exporting full audit history currently
materializes events in memory. Do not automatically retry uncertain outcomes.

Coverage measurement, a Python 3.12 runtime, non-Windows runs, dependency vulnerability
auditing, a reproducible dependency lock, and a fresh installed-wheel smoke check
were not performed. No coverage percentage or absence of dependency vulnerabilities
is claimed. No new packages or network access were needed for the checks above.
