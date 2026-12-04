from __future__ import annotations

import json
import unittest
from unittest.mock import patch

import yaml

from aegis import PolicyValidationError, load_policy
from aegis.policy.loader import MAX_POLICY_BYTES
from tests.support import document, rule


class PolicyLoaderTests(unittest.TestCase):
    def reject(self, value: object) -> None:
        with self.assertRaises(PolicyValidationError):
            load_policy(value)

    def test_valid_minimal_policy_and_bytes(self) -> None:
        text = "schema_version: 1\npolicy_id: minimal\ndefault: DENY\nrules: []\n"
        self.assertEqual(load_policy(text).rules, ())
        self.assertEqual(load_policy(text), load_policy(text.encode()))

    def test_three_effects_supported(self) -> None:
        for effect in ("ALLOW", "DENY", "REQUIRE_APPROVAL"):
            with self.subTest(effect=effect):
                self.assertEqual(
                    load_policy(json.dumps(document(rule(effect)))).rules[0].effect, effect
                )

    def test_missing_top_level_fields(self) -> None:
        for field in document():
            with self.subTest(field=field):
                data = document()
                del data[field]
                self.reject(json.dumps(data))

    def test_missing_selectors(self) -> None:
        for selector in rule()["match"]:
            with self.subTest(selector=selector):
                entry = rule()
                del entry["match"][selector]
                self.reject(json.dumps(document(entry)))

    def test_missing_rule_fields(self) -> None:
        for field in ("id", "effect", "match"):
            with self.subTest(field=field):
                entry = rule()
                del entry[field]
                self.reject(json.dumps(document(entry)))

    def test_unknown_fields_at_each_schema_level(self) -> None:
        for level in ("document", "rule", "match", "condition"):
            with self.subTest(level=level):
                entry = rule()
                entry["conditions"] = [{"path": "/mode", "operator": "eq", "value": "read"}]
                data = document(entry)
                target = {
                    "document": data,
                    "rule": entry,
                    "match": entry["match"],
                    "condition": entry["conditions"][0],
                }[level]
                target["unknown"] = True
                self.reject(json.dumps(data))

    def test_duplicate_top_level_keys(self) -> None:
        self.reject("schema_version: 1\npolicy_id: one\npolicy_id: two\ndefault: DENY\nrules: []")

    def test_duplicate_nested_and_escaped_keys(self) -> None:
        self.reject(
            '{"schema_version":1,"policy_id":"one","default":"DENY","rules":[],"rul\\u0065s":[]}'
        )
        self.reject("outer:\n  key: first\n  key: second")

    def test_duplicate_rule_ids(self) -> None:
        self.reject(json.dumps(document(rule(), rule("DENY"))))

    def test_unsafe_yaml_constructs(self) -> None:
        cases = [
            "value: &anchor text",
            "value: *anchor",
            "value: !!str text",
            "value: !!python/object/apply:os.system ['must-not-run']",
            "%YAML 1.1\n---\nvalue: text",
            "value: {<<: {key: value}}",
            "value: {'<<': value}",
            "value: !custom text",
        ]
        for text in cases:
            with self.subTest(text=text):
                self.reject(text)

    def test_multiple_documents_and_syntax_errors(self) -> None:
        for text in ("---\na: b\n---\nc: d", "rules: [", "a:\n\tbad: value", ""):
            with self.subTest(text=text):
                self.reject(text)

    def test_invalid_input_types_and_encoding(self) -> None:
        for value in (None, {}, [], 1, b"\xff", "\ud800"):
            with self.subTest(value=repr(value)):
                self.reject(value)

    def test_invalid_schema_version_and_default(self) -> None:
        cases = (
            ("schema_version", True),
            ("schema_version", "1"),
            ("schema_version", 2),
            ("default", "ALLOW"),
            ("default", "REQUIRE_APPROVAL"),
        )
        for field, value in cases:
            with self.subTest(field=field, value=value):
                data = document()
                data[field] = value
                self.reject(json.dumps(data))

    def test_invalid_effects(self) -> None:
        for effect in ("allow", "APPROVE", True, None, 1):
            with self.subTest(effect=effect):
                self.reject(json.dumps(document(rule(effect))))

    def test_empty_nonstring_duplicate_and_partial_selectors(self) -> None:
        cases = ([], "reader", [1], [True], ["reader", "reader"], ["read*"], ["*", "reader"], [""])
        for value in cases:
            with self.subTest(value=value):
                self.reject(json.dumps(document(rule(agents=value))))

    def test_plain_scalar_subset(self) -> None:
        scalars = (
            "yes",
            "NO",
            "on",
            "Off",
            "True",
            "NULL",
            "~",
            "01",
            "0x10",
            "1.2",
            ".nan",
            "2026-10-25",
            "two words",
        )
        for scalar in scalars:
            with self.subTest(scalar=scalar):
                self.reject(f"schema_version: 1\npolicy_id: {scalar}\ndefault: DENY\nrules: []")
        text = "schema_version: 1\npolicy_id: 'yes'\ndefault: DENY\nrules: []"
        self.assertEqual(load_policy(text).policy_id, "yes")

    def test_nonstring_mapping_keys(self) -> None:
        for text in ("1: value", "null: value", "? [one, two]\n: value"):
            with self.subTest(text=text):
                self.reject(text)

    def test_invalid_conditions(self) -> None:
        cases = [
            {"path": "mode", "operator": "eq", "value": "read"},
            {"path": "/bad~2escape", "operator": "eq", "value": "read"},
            {"path": "/mode", "operator": "regex", "value": ".*"},
            {"path": "/mode", "operator": "eq"},
            {"path": "/mode", "operator": "eq", "value": 1.0},
            {"path": "/mode", "operator": "eq", "value": {}},
            {"path": "/mode", "operator": "eq", "value": 2**63},
            {"path": "/mode", "operator": "in", "values": []},
            {"path": "/mode", "operator": "in", "values": "read"},
            {"path": "/mode", "operator": "in", "values": ["read"] * 33},
        ]
        for condition in cases:
            with self.subTest(condition=condition):
                entry = rule()
                entry["conditions"] = [condition]
                self.reject(json.dumps(document(entry)))

    def test_policy_size_limit_is_utf8_bytes(self) -> None:
        self.reject("#" + "x" * MAX_POLICY_BYTES)
        self.reject(b"#" + b"x" * MAX_POLICY_BYTES)
        self.reject("#" + "\u20ac" * (MAX_POLICY_BYTES // 2))

    def test_depth_token_scalar_and_rule_budgets(self) -> None:
        for text in (
            "x: " + "[" * 25 + "null" + "]" * 25,
            "x: [" + ",".join("0" for _ in range(5000)) + "]",
            "x: '" + "a" * 4097 + "'",
            json.dumps(document(*(rule(rule_id=f"r{i}") for i in range(257)))),
        ):
            with self.subTest(length=len(text)):
                self.reject(text)

    def test_error_is_sanitized(self) -> None:
        secret = "DO_NOT_LEAK_SENTINEL"
        with self.assertRaises(PolicyValidationError) as caught:
            load_policy("value: [" + secret)
        self.assertNotIn(secret, str(caught.exception))

    def test_unexpected_parser_error_is_sanitized(self) -> None:
        with patch("aegis.policy.loader.yaml.load", side_effect=RuntimeError("secret")):
            with self.assertRaisesRegex(PolicyValidationError, "^INVALID_POLICY$"):
                load_policy("key: value")

    def test_global_safe_loader_is_not_modified(self) -> None:
        self.assertIs(yaml.safe_load("yes"), True)
        self.reject("schema_version: 1\npolicy_id: yes\ndefault: DENY\nrules: []")
        self.assertIs(yaml.safe_load("yes"), True)


if __name__ == "__main__":
    unittest.main()
