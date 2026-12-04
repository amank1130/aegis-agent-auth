"""Exercise the same CLI entry point used by policy CI."""

import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from aegis.cli import main

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"


class VerifyTests(unittest.TestCase):
    def test_broadened_export_fails_and_identifies_operation(self):
        with tempfile.TemporaryDirectory() as directory:
            policy = Path(directory) / "policy.yaml"
            policy.write_text(
                (EXAMPLES / "policies/export.yaml")
                .read_text()
                .replace("effect: REQUIRE_APPROVAL", "effect: ALLOW")
            )
            output = io.StringIO()
            with redirect_stdout(output):
                status = main(["verify", str(policy), str(EXAMPLES / "export-cases.json")])
            self.assertEqual(status, 1)
            self.assertIn(
                "FAIL external-customer-export expected=REQUIRE_APPROVAL actual=ALLOW",
                output.getvalue(),
            )
            self.assertIn("PASS cross-tenant-export", output.getvalue())

    def test_invalid_suites_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            suite = Path(directory) / "cases.json"
            for source in ('{"cases":[]}', '{"cases":[],"cases":[]}', "invalid-secret"):
                suite.write_text(source)
                error = io.StringIO()
                with redirect_stderr(error):
                    self.assertEqual(
                        main(["verify", str(EXAMPLES / "policies/export.yaml"), str(suite)]), 2
                    )
                self.assertNotIn("invalid-secret", error.getvalue())

    def test_require_rule_coverage_distinguishes_shadowed_and_explicit_deny(self):
        source = (EXAMPLES / "policies/export.yaml").read_text()
        rule = source[source.index("  - id:") :]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.yaml"
            suite = Path(directory) / "suite.json"
            import json

            case = json.loads((EXAMPLES / "export-cases.json").read_text())["cases"][0]
            case["expected"] = "DENY"
            suite.write_text(json.dumps({"cases": [case]}))
            deny = rule.replace("review-external-export", "deny-export").replace(
                "REQUIRE_APPROVAL", "DENY"
            )
            path.write_text(source + deny)
            args = ["verify", str(path), str(suite)]
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(main(args), 0)
                self.assertEqual(main([*args, "--require-rule-coverage"]), 1)
            self.assertIn("Rule coverage: 1/2", output.getvalue())
            self.assertIn("UNCOVERED review-external-export", output.getvalue())
            path.write_text(source[: source.index("  - id:")] + deny)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main([*args, "--require-rule-coverage"]), 0)
            path.write_text(
                source[: source.index("  - id:")]
                + deny
                + deny.replace("deny-export", "duplicate-effect")
            )
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(main([*args, "--require-rule-coverage"]), 1)
            self.assertIn("Rule coverage: 0/2", output.getvalue())
