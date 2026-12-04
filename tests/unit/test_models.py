from __future__ import annotations

import unittest
from dataclasses import FrozenInstanceError

from pydantic import ValidationError

from aegis import AgentIdentity, AuthorizationContext, FrozenObject, Resource
from tests.support import request


class RequestModelTests(unittest.TestCase):
    def test_valid_request_round_trip(self) -> None:
        context = AuthorizationContext.model_validate(request())
        self.assertEqual(context, AuthorizationContext.model_validate(context.model_dump()))
        self.assertEqual(context.model_dump()["arguments"], {"document_id": "public"})

    def test_all_request_fields_required(self) -> None:
        for field in request():
            with self.subTest(field=field):
                value = request()
                del value[field]
                with self.assertRaises(ValidationError):
                    AuthorizationContext.model_validate(value)

    def test_identity_and_approval_claim_fields_rejected(self) -> None:
        for field in ("approved", "approval", "verified", "role", "decision"):
            with self.subTest(field=field), self.assertRaises(ValidationError):
                AuthorizationContext.model_validate(request(**{field: True}))

    def test_nested_unknown_fields_rejected(self) -> None:
        for field, value in (
            ("agent", {"agent_id": "reader", "scope": "demo", "verified": True}),
            ("resource", {"kind": "document", "identifier": "public", "approved": True}),
        ):
            with self.subTest(field=field), self.assertRaises(ValidationError):
                AuthorizationContext.model_validate(request(**{field: value}))

    def test_identity_has_no_implicit_scope(self) -> None:
        with self.assertRaises(ValidationError):
            AgentIdentity(agent_id="reader")

    def test_identifiers_are_strict(self) -> None:
        for value in (1, True, "", " reader", "reader*", "reader\n", None):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                AuthorizationContext.model_validate(request(tool=value))

    def test_resource_rejects_controls_and_surrogates(self) -> None:
        for value in ("bad\nname", "bad\x00name", "bad\x7fname", "\ud800"):
            with self.subTest(value=repr(value)), self.assertRaises(ValidationError):
                Resource(kind="document", identifier=value)

    def test_nested_arguments_are_immutable_and_detached(self) -> None:
        raw = request(arguments={"nested": {"items": ["original"]}})
        context = AuthorizationContext.model_validate(raw)
        raw["arguments"]["nested"]["items"][0] = "changed"
        self.assertEqual(context.arguments["nested"]["items"], ("original",))
        with self.assertRaises(TypeError):
            context.arguments["new"] = "value"
        with self.assertRaises(FrozenInstanceError):
            context.arguments._items = ()
        with self.assertRaises(ValidationError):
            context.action = "write"

    def test_exported_arguments_are_detached(self) -> None:
        context = AuthorizationContext.model_validate(request(arguments={"items": ["a"]}))
        context.model_dump()["arguments"]["items"].append("b")
        self.assertEqual(context.arguments["items"], ("a",))

    def test_object_order_does_not_affect_snapshot(self) -> None:
        self.assertEqual(
            FrozenObject.from_dict({"b": 2, "a": 1}),
            FrozenObject.from_dict({"a": 1, "b": 2}),
        )

    def test_non_json_values_rejected(self) -> None:
        for value in (1.0, float("nan"), float("inf"), b"secret", (1, 2), {1, 2}, object()):
            with self.subTest(value=type(value)), self.assertRaises(ValidationError):
                AuthorizationContext.model_validate(request(arguments={"value": value}))

    def test_arguments_must_be_object(self) -> None:
        for value in (None, [], "{}", 0):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                AuthorizationContext.model_validate(request(arguments=value))

    def test_argument_keys_restricted(self) -> None:
        for key in (1, None, "x" * 129):
            with self.subTest(key=key), self.assertRaises(ValidationError):
                AuthorizationContext.model_validate(request(arguments={key: "value"}))

    def test_integer_bounds(self) -> None:
        for value in (-(2**63), 2**63 - 1):
            AuthorizationContext.model_validate(request(arguments={"value": value}))
        for value in (-(2**63) - 1, 2**63):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                AuthorizationContext.model_validate(request(arguments={"value": value}))

    def test_argument_budgets(self) -> None:
        deep: object = None
        for _ in range(20):
            deep = [deep]
        cases = [
            {"value": "x" * 4097},
            {"value": list(range(2049))},
            {"value": deep},
            {str(i): "x" * 4096 for i in range(9)},
        ]
        for value in cases:
            with self.subTest(case=list(value)[:1]), self.assertRaises(ValidationError):
                AuthorizationContext.model_validate(request(arguments=value))

    def test_arguments_not_in_request_repr(self) -> None:
        context = AuthorizationContext.model_validate(request(arguments={"secret": "sentinel"}))
        self.assertNotIn("sentinel", repr(context))

    def test_json_schema_can_be_generated(self) -> None:
        self.assertEqual(AuthorizationContext.model_json_schema()["type"], "object")


if __name__ == "__main__":
    unittest.main()
