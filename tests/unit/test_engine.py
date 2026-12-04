from __future__ import annotations

import itertools
import unittest
from unittest.mock import Mock, patch

from aegis import (
    AuthorizationContext,
    Decision,
    PolicyDocument,
    PolicyEngine,
    PolicyValidationError,
    ReasonCode,
)
from tests.support import AUTHENTICATION, IDENTITY, document, engine, registry, request, rule


class PolicyEngineTests(unittest.TestCase):
    def evaluate(self, evaluator: PolicyEngine, value: object = None):
        return evaluator.evaluate(
            request() if value is None else value, authentication=AUTHENTICATION
        )

    def test_explicit_allow(self) -> None:
        result = self.evaluate(engine(rule()))
        self.assertEqual(result.decision, Decision.ALLOW)
        self.assertEqual(result.reason, ReasonCode.EXPLICIT_ALLOW)

    def test_default_deny(self) -> None:
        self.assertEqual(self.evaluate(engine()).reason, ReasonCode.NO_MATCH)

    def test_deny_precedence_independent_of_order(self) -> None:
        entries = [rule("ALLOW", "a"), rule("REQUIRE_APPROVAL", "r"), rule("DENY", "d")]
        for ordering in itertools.permutations(entries):
            with self.subTest(order=[entry["id"] for entry in ordering]):
                result = self.evaluate(engine(*ordering))
                self.assertEqual(result.decision, Decision.DENY)
                self.assertEqual(result.reason, ReasonCode.EXPLICIT_DENY)
                self.assertEqual(result.matched_rule_ids, ("a", "d", "r"))

    def test_approval_precedence_independent_of_order(self) -> None:
        entries = [rule("ALLOW", "a"), rule("REQUIRE_APPROVAL", "r")]
        for ordering in itertools.permutations(entries):
            result = self.evaluate(engine(*ordering))
            self.assertEqual(result.decision, Decision.REQUIRE_APPROVAL)
            self.assertEqual(result.reason, ReasonCode.APPROVAL_REQUIRED)

    def test_approval_rule_is_conditional_grant(self) -> None:
        self.assertEqual(
            self.evaluate(engine(rule("REQUIRE_APPROVAL"))).decision, Decision.REQUIRE_APPROVAL
        )

    def test_no_verifier_denies_even_with_allow_all(self) -> None:
        evaluator = engine(rule(), identity_verifier=None)
        self.assertEqual(self.evaluate(evaluator).reason, ReasonCode.UNVERIFIED_IDENTITY)

    def test_missing_or_forged_authentication_denies(self) -> None:
        evaluator = engine(rule())
        for evidence in (None, "approved", {"verified": True}, IDENTITY, True):
            with self.subTest(evidence=type(evidence)):
                result = evaluator.evaluate(request(), authentication=evidence)
                self.assertEqual(result.reason, ReasonCode.UNVERIFIED_IDENTITY)

    def test_identity_and_scope_mismatch_denies(self) -> None:
        identities = (
            {"agent_id": "admin", "scope": "demo"},
            {"agent_id": "reader", "scope": "other"},
        )
        for identity in identities:
            with self.subTest(identity=identity):
                self.assertEqual(
                    self.evaluate(engine(rule()), request(agent=identity)).reason,
                    ReasonCode.IDENTITY_MISMATCH,
                )

    def test_verifier_cannot_return_claim_dict_or_bool(self) -> None:
        for value in (True, {"agent_id": "reader", "scope": "demo"}):
            verifier = Mock()
            verifier.verify.return_value = value
            self.assertEqual(
                self.evaluate(engine(rule(), identity_verifier=verifier)).reason,
                ReasonCode.UNVERIFIED_IDENTITY,
            )

    def test_verifier_exception_fails_closed(self) -> None:
        verifier = Mock()
        verifier.verify.side_effect = RuntimeError("secret")
        result = self.evaluate(engine(rule(), identity_verifier=verifier))
        self.assertEqual(result.reason, ReasonCode.INTERNAL_ERROR)
        self.assertNotIn("secret", result.model_dump_json())

    def test_wrong_audience_denies(self) -> None:
        self.assertEqual(
            self.evaluate(engine(rule()), request(audience="other-host")).reason,
            ReasonCode.WRONG_AUDIENCE,
        )

    def test_each_selector_is_required_to_match(self) -> None:
        for selector in rule()["match"]:
            with self.subTest(selector=selector):
                entry = rule(**{selector: ["different"]})
                self.assertEqual(self.evaluate(engine(entry)).reason, ReasonCode.NO_MATCH)

    def test_explicit_whole_field_wildcards(self) -> None:
        entry = rule(**{selector: ["*"] for selector in rule()["match"]})
        self.assertEqual(self.evaluate(engine(entry)).decision, Decision.ALLOW)
        self.assertEqual(
            self.evaluate(engine(entry), request(tool="unknown")).reason, ReasonCode.UNKNOWN_TOOL
        )

    def test_unknown_tool_action_and_revision(self) -> None:
        for change, expected in (
            ({"tool": "unknown"}, ReasonCode.UNKNOWN_TOOL),
            ({"action": "delete"}, ReasonCode.UNKNOWN_ACTION),
            ({"tool_revision": "v2"}, ReasonCode.TOOL_REVISION_MISMATCH),
        ):
            with self.subTest(change=change):
                self.assertEqual(self.evaluate(engine(rule()), request(**change)).reason, expected)

    def test_invalid_tool_arguments_deny(self) -> None:
        cases = (
            {},
            {"document_id": 1},
            {"document_id": "public", "limit": "10"},
            {"document_id": "public", "extra": True},
        )
        for arguments in cases:
            with self.subTest(arguments=arguments):
                self.assertEqual(
                    self.evaluate(engine(rule()), request(arguments=arguments)).reason,
                    ReasonCode.INVALID_ARGUMENTS,
                )

    def test_resource_confusion_denies(self) -> None:
        result = self.evaluate(engine(rule()), request(arguments={"document_id": "private"}))
        self.assertEqual(result.reason, ReasonCode.RESOURCE_MISMATCH)

    def test_unauthorized_resource_denies(self) -> None:
        value = request(
            resource={"kind": "document", "identifier": "private"},
            arguments={"document_id": "private"},
        )
        self.assertEqual(self.evaluate(engine(rule()), value).reason, ReasonCode.NO_MATCH)

    def test_unauthorized_action_denies(self) -> None:
        self.assertEqual(
            self.evaluate(engine(rule()), request(action="write")).reason, ReasonCode.NO_MATCH
        )

    def test_effective_argument_defaults_are_evaluated(self) -> None:
        entry = rule()
        entry["conditions"] = [{"path": "/mode", "operator": "eq", "value": "read"}]
        evaluator = engine(entry)
        self.assertEqual(self.evaluate(evaluator).decision, Decision.ALLOW)
        changed = request(arguments={"document_id": "public", "mode": "write"})
        self.assertEqual(self.evaluate(evaluator, changed).reason, ReasonCode.NO_MATCH)

    def test_all_conditions_must_match(self) -> None:
        entry = rule()
        entry["conditions"] = [
            {"path": "/mode", "operator": "eq", "value": "read"},
            {"path": "/limit", "operator": "in", "values": [1, 2]},
        ]
        evaluator = engine(entry)
        self.assertEqual(self.evaluate(evaluator).reason, ReasonCode.NO_MATCH)
        matching = request(arguments={"document_id": "public", "limit": 2})
        self.assertEqual(self.evaluate(evaluator, matching).decision, Decision.ALLOW)

    def test_missing_condition_path_does_not_match_null(self) -> None:
        entry = rule()
        entry["conditions"] = [{"path": "/metadata/missing", "operator": "eq", "value": None}]
        self.assertEqual(self.evaluate(engine(entry)).reason, ReasonCode.NO_MATCH)
        value = request(arguments={"document_id": "public", "metadata": {"missing": None}})
        self.assertEqual(self.evaluate(engine(entry), value).decision, Decision.ALLOW)

    def test_boolean_and_integer_are_distinct(self) -> None:
        for operator, extra in (("eq", {"value": 1}), ("in", {"values": [0, 1]})):
            entry = rule()
            entry["conditions"] = [{"path": "/enabled", "operator": operator, **extra}]
            value = request(arguments={"document_id": "public", "enabled": True})
            self.assertEqual(self.evaluate(engine(entry), value).reason, ReasonCode.NO_MATCH)

    def test_json_pointer_escaping_and_array_indices(self) -> None:
        entry = rule()
        entry["conditions"] = [
            {"path": "/metadata/a~1b/~0key", "operator": "eq", "value": "ok"},
            {"path": "/tags/0", "operator": "eq", "value": "safe"},
        ]
        value = request(
            arguments={
                "document_id": "public",
                "metadata": {"a/b": {"~key": "ok"}},
                "tags": ["safe"],
            }
        )
        self.assertEqual(self.evaluate(engine(entry), value).decision, Decision.ALLOW)

    def test_invalid_or_out_of_range_array_indices_do_not_match(self) -> None:
        for path in ("/tags/01", "/tags/-1", "/tags/100", "/mode/key"):
            entry = rule()
            entry["conditions"] = [{"path": path, "operator": "eq", "value": "safe"}]
            self.assertEqual(self.evaluate(engine(entry)).reason, ReasonCode.NO_MATCH)

    def test_malformed_request_and_approval_claims_deny(self) -> None:
        cases = (
            None,
            [],
            "ALLOW",
            request(approved=True),
            request(arguments={"value": float("nan")}),
        )
        for value in cases:
            with self.subTest(value=type(value)):
                self.assertEqual(
                    engine(rule()).evaluate(value, authentication=AUTHENTICATION).reason,
                    ReasonCode.INVALID_REQUEST,
                )

    def test_unvalidated_constructed_model_is_revalidated(self) -> None:
        forged = AuthorizationContext.model_construct(**request(approved=True, tool=1))
        self.assertEqual(self.evaluate(engine(rule()), forged).reason, ReasonCode.INVALID_REQUEST)

    def test_invalid_engine_configuration_is_rejected(self) -> None:
        invalid = PolicyDocument.model_construct(**{**document(), "default": "ALLOW"})
        with self.assertRaises(PolicyValidationError):
            PolicyEngine(invalid, registry=registry(), audience="test-host")

    def test_unexpected_matcher_error_fails_closed(self) -> None:
        with patch("aegis.policy.engine._matches", side_effect=RuntimeError("secret")):
            result = self.evaluate(engine(rule()))
        self.assertEqual(result.decision, Decision.DENY)
        self.assertEqual(result.reason, ReasonCode.INTERNAL_ERROR)

    def test_resolver_is_not_called_before_identity_verification(self) -> None:
        resolver = Mock(side_effect=AssertionError("must not resolve"))
        evaluator = engine(rule(), registry=registry(resolver), identity_verifier=None)
        self.assertEqual(self.evaluate(evaluator).decision, Decision.DENY)
        resolver.assert_not_called()

    def test_resolver_exception_fails_closed(self) -> None:
        resolver = Mock(side_effect=RuntimeError("secret"))
        self.assertEqual(
            self.evaluate(engine(rule(), registry=registry(resolver))).reason,
            ReasonCode.INTERNAL_ERROR,
        )

    def test_engine_does_not_invoke_tools(self) -> None:
        # Tool handlers cannot be attached to a registry or passed to evaluate.
        evaluator = engine(rule())
        self.assertFalse(hasattr(evaluator, "execute"))
        self.assertFalse(hasattr(evaluator, "invoke"))
        self.assertFalse(hasattr(registry(), "execute"))
        self.assertEqual(self.evaluate(evaluator).decision, Decision.ALLOW)


if __name__ == "__main__":
    unittest.main()
