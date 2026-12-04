# Contributing to AEGIS

Contributions are provided under Apache-2.0. Keep changes scoped, reviewable, and
accompanied by tests for the security behavior they change.

## Development environment

Use Python 3.12+ and an isolated environment. Runtime dependencies are Pydantic v2
and PyYAML v6, with minimum versions in `pyproject.toml`. Tests use the standard
library's `unittest`; pytest is not required. Optional development tools are Ruff,
mypy, PyYAML type stubs, and `build`.

Installing dependencies can use network access; obtain authorization where your
environment requires it. Never change a shared interpreter just to run tests.
When dependencies are already present, set `PYTHONPATH=src` to test the checkout
without installation. On PowerShell:

```powershell
$env:PYTHONPATH = "$PWD\src"
python -B -m unittest discover -s tests -t . -v
python -B examples/evaluate_policy.py
python -B examples/guarded_execution.py
python -B examples/approval_workflow.py
```

When the optional tools are installed, also run:

```text
ruff check .
ruff format --check .
mypy
python -m build --no-isolation
```

Build verification requires the `setuptools>=77` backend and its build
requirements. Report unavailable checks explicitly; do not replace a missing
type check, linter, or runtime matrix with a claim of verification.

## Security-sensitive changes

Preserve these invariants:

- Evaluation never executes a tool. Contract-only registration remains separate
  from trusted executable bindings. Only the guarded executor invokes handlers.
- Identity is independently authenticated by a trusted host verifier.
- Approval claims in model output or request data do not confer authority.
- Human approval requires independent authentication, explicit allowlist membership,
  scope matching, and confirmation of the exact frozen review binding.
- Approval consumption, its audit event, and execution admission must share one
  SQLite transaction. Replay, mismatch, expiration, or persistence failure blocks.
- Policy is freshly evaluated before approved admission; DENY always overrides
  approval. Never rearm consumed references after tool/audit failures.
- All selectors are explicit; unmatched requests deny.
- Denial overrides approval, and approval overrides allowance, regardless of order.
- Policy parsing is bounded, uses restricted safe constructors, and rejects
  duplicate keys, aliases, anchors, tags, directives, merge keys, and extra fields.
- Arguments are deeply immutable snapshots; defaults are validated before matching.
- Invalid inputs and unexpected errors fail closed without exposing raw secrets.
- Execute the exact immutable effective request that was authorized, after one
  preparation pass. Commit a durable SQLite admission before handler invocation.
- Admission persistence failure blocks. Post-invocation logging failure reports
  uncertainty without retrying or exposing the tool's output.
- Audit schemas accept no raw arguments, credentials, tokens, outputs, exception
  messages, or caller-controlled text; metadata uses keyed references.

Tests create and remove only their own temporary files beneath
`.verification/tests`, with a resolved-path boundary check before cleanup.
Real database files and application data must never be used by tests.

Exercise changed behavior, adverse inputs, and relevant failure paths. Avoid tests
that only assert private implementation details. Keep all tests local and
deterministic, using synthetic data. Do not add an external service or dependency
without explaining why the existing contracts and standard library are insufficient.

Changes to policy semantics require a documented compatibility decision. Changes
to identity, approval, request binding, or execution boundaries require security
review and regression tests. Follow [SECURITY.md](SECURITY.md) for vulnerabilities.
