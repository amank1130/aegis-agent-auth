"""Assemble the private preview's standalone consumer app from its tested sources."""

import argparse
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    destination = parser.parse_args().directory
    destination.mkdir(parents=True, exist_ok=True)
    with ZipFile(destination / "vault-preview.zip", "w", ZIP_DEFLATED) as bundle:
        for relative in (
            "examples/document_vault.py",
            "examples/versioned_vault.py",
            "tests/unit/test_versioned_vault.py",
            "docs/preview-evaluation.md",
            "docs/preview-a3.md",
            "examples/tenant_vault.py",
            "examples/shared_vault_sessions.py",
            "tests/unit/test_tenant_vault.py",
            "tests/unit/test_distributed_revocation.py",
            "trials/isolated_export/agent.py",
            "trials/isolated_export/run.py",
            "examples/export_pilot.py",
            "examples/policies/vault.yaml",
            "tests/unit/test_document_vault.py",
        ):
            bundle.write(ROOT / relative, relative)
        for package in ("examples", "tests", "tests/unit", "trials", "trials/isolated_export"):
            bundle.writestr(f"{package}/__init__.py", "")
        bundle.write(ROOT / "scripts/verify_preview.py", "verify.py")


if __name__ == "__main__":
    main()
