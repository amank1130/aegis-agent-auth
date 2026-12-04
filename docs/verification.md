# Verification history

The current results are in [the Milestone 4 report](verification-milestone4.md).
Environment setup and earlier execution/audit results remain in
[the Milestone 3 report](verification-milestone3.md).
The earlier Milestones 1 and 2 report is preserved below as historical evidence.

## Milestones 1 and 2

Verification date: 2026-10-25. Scope: the project foundation and policy engine.
No packages were installed, no network access was used, and no system settings
were changed during this implementation. All project writes were inside the
workspace. Existing files were not deleted.

## Environment

- Windows, existing CPython 3.13.14 environment.
- Interpreter: local Python installation.
- Existing Pydantic 2.12.5 and PyYAML 6.0.2.
- `PYTHONPATH` set to the checkout's `src` directory for individual commands.
- Python invoked with `-B` to avoid modifying the shared environment's bytecode.

## Checks

| Check | Result |
| --- | --- |
| `python -B -m unittest discover -s tests -t . -v` | PASS: 76 tests; zero failures, errors, or skips in the final run. |
| `python -B examples/evaluate_policy.py` | PASS: authenticated evidence yields `ALLOW / EXPLICIT_ALLOW`; missing evidence yields `DENY / UNVERIFIED_IDENTITY`. |
| Python 3.12 grammar via `ast.parse(..., feature_version=(3, 12))` | PASS: all 16 Python files. This is not a Python 3.12 runtime test. |
| `pyproject.toml` parsing and metadata assertions | PASS: Python requirement, license, package discovery, `py.typed`, and runtime dependencies. |
| Local Markdown link existence checks | PASS: no missing local targets. |
| Ruff lint/format checks | NOT RUN: Ruff is not installed in the available verification environment. |
| mypy strict type check | NOT RUN: mypy and PyYAML type stubs are not installed there. |
| Wheel/sdist build and installation test | NOT RUN: `build`, `setuptools`, and `wheel` are absent there. Backend requires `setuptools>=77`. |
| Coverage measurement | NOT RUN: coverage tooling is absent; no coverage percentage is claimed. |
| Python 3.12 runtime and other platforms | NOT RUN: the available dependency-equipped interpreter is Windows Python 3.13.14. |
| Dependency vulnerability audit | NOT RUN: no network access was authorized; dependencies are not claimed vulnerability-free. |

The suite includes invalid policies, duplicate keys, unsafe YAML, parser budgets,
missing selectors, strict request types, immutable arguments, all three outcomes,
rule precedence permutations, host identity verification, unauthorized operations,
resource confusion, forged approval claims, and injected unexpected failures.
Approval lifecycle/replay tests belong to the future approval service; no approval
fulfillment exists in this milestone.

During development, the initial 76-test run reported one test-fixture error from
a duplicate Python keyword argument. It was corrected, and the suite was rerun.
An initial documentation-link check also identified this report before it was
created; the final link check passed. A recursive Pydantic schema issue was caught
by the first import smoke check and corrected before the passing test runs.

Optional development dependencies are declared in `pyproject.toml`. Installing
them, running a network vulnerability audit, and expanding the runtime matrix
require the corresponding authorization in this workspace. These unavailable
checks have not been treated as passes.
