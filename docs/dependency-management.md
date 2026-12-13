# Dependency locking and security audits

AEGIS uses [uv](https://docs.astral.sh/uv/) version `0.12.0` to resolve the
Python project dependencies. The checked-in `uv.lock` records exact versions,
environment markers and artifact hashes for the supported Python/platform
range. CI installs with `uv sync --locked`; it fails if `pyproject.toml` and the
lockfile disagree.

## Set up a development environment

Install uv using its [official instructions](https://docs.astral.sh/uv/getting-started/installation/).
From the repository root:

```powershell
uv sync --locked --all-extras
uv run --locked --no-sync python -B -W error::ResourceWarning -m unittest discover -s tests -t . -v
uv run --locked --no-sync ruff check .
uv run --locked --no-sync ruff format --check .
uv run --locked --no-sync mypy
```

On macOS or Linux, the same commands work in a POSIX shell. Python 3.12 or newer
must be installed. `uv sync` creates the project `.venv` and installs only the
versions recorded in `uv.lock`.

## Update dependencies

Change the direct dependency declaration in `pyproject.toml`, then run:

```powershell
uv lock
uv sync --locked --all-extras
```

Review the `uv.lock` diff. Upgrade unrelated packages only when that is part of
the change; use `uv lock --upgrade` deliberately, then review and test the full
result. Do not hand-edit resolved versions or hashes.

The lockfile makes a resolved environment repeatable. It does not guarantee that
the packages are benign, vulnerability-free, or appropriate for every use.

## Audit known vulnerabilities

The scheduled GitHub Actions audit runs weekly and whenever dependency metadata,
the lockfile or the audit workflow changes. It uses `pip-audit` against the full
locked runtime, optional and development dependency set. The known-vulnerable
smolagents trial dependency is deliberately excluded from the lock and CI until
upstream publishes a verifiably remediated release. The exported
requirements include hashes, and audit dependency resolution is disabled so the
report corresponds to those exact locked versions:

```powershell
New-Item -ItemType Directory -Force .verification | Out-Null
uv sync --locked --all-extras
uv export --quiet --locked --all-extras --all-groups --no-emit-project --no-header --no-annotate --output-file .verification/audit-requirements.txt
uv run --locked --no-sync python -m pip_audit --strict --disable-pip --require-hashes --requirement .verification/audit-requirements.txt
```

The audit queries the Python Package Index vulnerability service and requires
network access. A failing audit blocks CI; review the advisory, update the
dependency declaration or lock, and rerun the checks. Do not add suppressions
without documenting the affected advisory and rationale.

This detects published Python package advisories. It does not detect malicious
packages without advisories, vulnerabilities in native libraries bundled or
used by dependencies, application-code vulnerabilities, or every transitive
runtime condition. A clean report is not a claim that AEGIS or its dependencies
are secure.
