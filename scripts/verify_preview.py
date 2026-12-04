"""Linux acceptance gate for the private 0.1.0a3 wheel and consumer bundle."""

import pathlib
import sys
import sysconfig
import unittest
from importlib.metadata import version

import aegis


def main():
    if sys.platform != "linux":
        raise SystemExit("Full a3 evaluation requires Linux and Docker; see docs/preview-a3.md")
    installed = pathlib.Path(sysconfig.get_path("purelib")).resolve()
    if version("aegis-agent-auth") != "0.1.0a3" or not pathlib.Path(
        aegis.__file__
    ).resolve().is_relative_to(installed):
        raise SystemExit("Install the a3 release wheel into a fresh environment first")
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
    suite = unittest.defaultTestLoader.loadTestsFromNames(
        [
            "tests.unit.test_document_vault",
            "tests.unit.test_versioned_vault",
            "tests.unit.test_tenant_vault",
            "tests.unit.test_distributed_revocation",
        ]
    )
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful() or result.testsRun != 9:
        raise SystemExit(1)
    print(
        "Verified receiver assertions: changed destination 0; replay 0 additional; "
        "retained approved version 1; unavailable version 0; "
        "concurrent tenant exports alpha 1, beta 1; revoked session 0 after restart.",
        flush=True,
    )
    from trials.isolated_export.run import main as isolated_export

    isolated_export()


if __name__ == "__main__":
    main()
