# Milestone 3 verification

Scope: guarded synchronous tool execution and durable, redacted local SQLite
auditing. Milestone 4 approval fulfillment remains unimplemented and blocked.
The original 76 tests were retained; the expanded suite contains 129 tests.

## Environment and installation authorization

The user explicitly approved installing declared runtime/development dependencies,
coverage, and wheel, with network access, into the workspace `.venv` directory.
The initial PyPI request failed with Windows socket error 10013. No package was
downloaded successfully by that attempt. No system setting was changed.

Existing local uv wheel-cache contents were copied into `.verification`, preserved
without source changes, and repackaged into local wheel archives for installation
using `uv pip install --offline --no-index`. The original user cache was not modified.
No external integrations or production tools were used.

| Environment | Purpose | Runtime dependencies |
| --- | --- | --- |
| `.venv` / CPython 3.13.14 | Primary source-tree tests, Ruff, package builds | Pydantic 2.12.5; PyYAML 6.0.2 |
| `.venv/verification` / CPython 3.14.6 | Cached mypy 2.1.0 and second runtime test | Pydantic 2.13.4; PyYAML 6.0.3 |
| `.venv/wheel-smoke` / CPython 3.13.14 | Clean installation of the actual built wheel | Pydantic 2.12.5; PyYAML 6.0.2 |

Ruff version: 0.15.20. Setuptools backend: 84.0.0. PyYAML stubs:
6.0.12.20250516. The available cached mypy wheel requires Python 3.14, so it uses
the separate verification environment under the approved `.venv` directory.
The optional mypy compatibility range now includes v2. Runtime dependencies
remain exactly Pydantic and PyYAML; execution/auditing add only standard-library code.

## Exact final results

| Check | Result |
| --- | --- |
| Python 3.13.14 source-tree suite | PASS: 129 tests, 0 failures, 0 errors, 0 skips. |
| Python 3.14.6 source-tree suite | PASS: 129 tests, 0 failures, 0 errors, 0 skips. |
| Clean installed-wheel suite, Python 3.13.14 | PASS: 129 tests, 0 failures, 0 errors, 0 skips; import path confirmed inside `wheel-smoke/Lib/site-packages`. |
| Resource warnings | Tests run with `-W error::ResourceWarning`; no database-resource warnings in final runs. |
| Ruff lint | PASS: `ruff check .`. |
| Ruff formatting | PASS: `ruff format --check .`; 25 project Python files. Generated build/cache directories excluded. |
| Strict mypy, configured Python 3.12 target | PASS: no issues in 13 source files. |
| Wheel build | PASS: `aegis_agent_auth-0.1.0a1-py3-none-any.whl`, using the setuptools backend directly. |
| Source distribution build | PASS: `aegis_agent_auth-0.1.0a1.tar.gz`, using the setuptools backend directly. |
| Package dependency consistency | PASS: `uv pip check` for all three environments; 10, 14, and 7 packages respectively. |
| Decision-only example | PASS: `ALLOW / EXPLICIT_ALLOW`, then `DENY / UNVERIFIED_IDENTITY`. |
| Guarded synthetic example | PASS: successful authenticated invocation, blocked unauthenticated request, blocked `REQUIRE_APPROVAL`; four committed events on the first run. |
| Python 3.12 grammar check | PASS: 25 project Python files. Not a Python 3.12 runtime test. |
| TOML, local documentation links, wheel/source contents | PASS: configuration parses, local links resolve, runtime wheel contents match source, and source distribution includes documentation/tests/examples without local environments or caches. |

Primary source-tree test command, with `PYTHONPATH=src`:

```powershell
.venv\Scripts\python.exe -B -W error::ResourceWarning -m unittest discover -s tests -t . -v
```

The second runtime uses `.venv\verification\Scripts\python.exe` and `-q`.
The installed-wheel run uses `.venv\wheel-smoke\Scripts\python.exe`, `-q`, and
an unset `PYTHONPATH`, with a separate assertion that `aegis.__file__` is in the
clean environment's site-packages directory. Tests load from the checkout while
the SDK loads from the installed wheel.

Other executed verification commands:

```powershell
.venv\Scripts\ruff.exe check .
.venv\Scripts\ruff.exe format --check .
.venv\verification\Scripts\python.exe -B -m mypy --cache-dir .verification/mypy-cache
.venv\Scripts\python.exe -B examples/evaluate_policy.py
.venv\Scripts\python.exe -B examples/guarded_execution.py
```

Wheel and sdist builds used `setuptools.build_meta.build_wheel` and `build_sdist`
with `.verification/dist` as the destination. Offline installation of that wheel
was tested in the clean environment. Artifacts and transient verification data
are ignored by source control. Test cleanup validates resolved paths and removes
only its own generated temporary directories beneath `.verification/tests`.

## Security cases exercised

- Unknown tools/actions/revisions; missing or forged authentication; wrong
  audience, identity, and scope; invalid arguments; inconsistent resources;
  unmatched and explicitly denied policy; malformed policy; and unexpected failures.
- Zero handler calls for every blocked case, including `REQUIRE_APPROVAL`, forged
  caller decisions, invalid approval claims, pre-execution audit failure, and locks.
- One effective preparation pass; identical policy/handler request objects;
  detached/frozen nested arguments; validated defaults; original-input mutation
  during admission cannot change invocation arguments.
- Separate-connection visibility of committed admission before invocation;
  rollback on failed commit; durable reopen; concurrent independent attempts;
  duplicate/mismatched audit transitions rejected.
- Tool exceptions, unsupported deferred results, process interruption, post-tool
  audit failure, uncertain outcomes, suppressed outputs, and no automatic retries.
- Secret sentinels absent from JSONL exports and SQLite bytes, including nested
  arguments, credentials, outputs, exception text, caller identifiers, and log injection.
- Closed event schema and conservative HMAC projections; corrupted stored events
  fail validation rather than being exported as arbitrary text.

## Corrected failures and unavailable checks

The initial 123-test expansion had three Windows cleanup errors caused by test
fixtures using SQLite context managers without explicitly closing connections.
Those fixtures were corrected. A full rerun passed before additional security
tests brought the final total to 129. Initial Ruff checks found formatting/import
issues; strict mypy found eight existing schema/loader typing issues. Both gates
pass after correction, without disabling strict type checking or security tests.

The first offline resolver attempt could not locate all cache index records.
Local wheel archives reconstructed from the unchanged cached contents allowed
offline installation without a successful network request.

Coverage and the `build` frontend are absent from the cache and could not be
installed through the blocked network. No coverage percentage or branch-coverage
claim is made. Package builds were still verified directly through the installed
setuptools backend; absence of the frontend did not prevent wheel/sdist verification.
Standalone wheel tooling was unavailable; the backend's wheel implementation
successfully produced the installed/tested artifact.

A Python 3.12 runtime, non-Windows tests, a network dependency vulnerability audit,
and a reproducible dependency lock remain outstanding. Compatibility checks do
not establish absence of dependency vulnerabilities.

## Remaining security limits

All ten Milestone 3 functional requirements are implemented. The host, verifier,
schemas, resolvers, handlers, and local storage administrators remain trusted.
The SDK is not a sandbox and cannot stop direct calls outside its guarded path.
The journal is not encrypted or tamper-proof; filesystem ACLs, storage durability,
disk capacity, and retention are host responsibilities. Reading/exporting the
whole journal currently materializes its events in memory.

Admission and tool side effects are not atomic. Crash windows and partial tool
effects can leave outcomes unknown; request IDs do not deduplicate attempts.
Process-control exceptions are re-raised after best-effort interruption logging.
Reference keys are ephemeral per executor, limiting cross-restart correlation.
Async tools, external resource-race defenses, and all production integrations
remain unsupported. Human approval validation, expiry, and replay prevention
belong to Milestone 4; approval-required execution always stops until then.
