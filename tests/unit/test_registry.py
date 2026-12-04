from __future__ import annotations

import unittest
from functools import partial

from pydantic import ConfigDict

from aegis import (
    AuthorizationContext,
    ExecutableToolRegistry,
    RegistryError,
    ToolArguments,
    ToolBinding,
    ToolRegistry,
    ToolSpec,
)
from tests.support import DocumentArguments, registry, request, resolve_resource


class RegistryTests(unittest.TestCase):
    def test_defaults_are_expanded(self) -> None:
        prepared = registry().prepare(AuthorizationContext.model_validate(request()))
        self.assertEqual(prepared.arguments["mode"], "read")
        self.assertEqual(prepared.arguments["limit"], 10)

    def test_duplicate_registrations_rejected(self) -> None:
        spec = ToolSpec("documents", "v1", frozenset({"read"}), DocumentArguments, resolve_resource)
        with self.assertRaises(RegistryError):
            ToolRegistry([spec, spec])

    def test_invalid_registration_fields(self) -> None:
        valid = dict(
            tool_id="documents",
            revision="v1",
            actions=frozenset({"read"}),
            argument_schema=DocumentArguments,
            resource_resolver=resolve_resource,
        )
        cases = (
            {"tool_id": "*"},
            {"actions": frozenset()},
            {"actions": {"read"}},
            {"revision": 1},
            {"argument_schema": dict},
            {"resource_resolver": None},
        )
        for changes in cases:
            with self.subTest(changes=changes), self.assertRaises(RegistryError):
                ToolSpec(**{**valid, **changes})

    def test_permissive_argument_models_rejected(self) -> None:
        class CoercingArguments(ToolArguments):
            model_config = ConfigDict(strict=False)

        class ExtraArguments(ToolArguments):
            model_config = ConfigDict(extra="allow")

        for model in (CoercingArguments, ExtraArguments):
            with self.subTest(model=model), self.assertRaises(RegistryError):
                ToolSpec("documents", "v1", frozenset({"read"}), model, resolve_resource)

    def test_registry_contains_no_tool_handler_field(self) -> None:
        with self.assertRaises(TypeError):
            ToolSpec(
                "documents",
                "v1",
                frozenset({"read"}),
                DocumentArguments,
                resolve_resource,
                handler=lambda: None,
            )

    def test_bindings_reject_invalid_or_duplicate_handlers(self) -> None:
        spec = ToolSpec("documents", "v1", frozenset({"read"}), DocumentArguments, resolve_resource)
        with self.assertRaises(RegistryError):
            ToolBinding(spec, None)
        binding = ToolBinding(spec, lambda request: None)
        with self.assertRaises(RegistryError):
            ExecutableToolRegistry([binding, binding])
        self.assertIsInstance(ExecutableToolRegistry([binding]).contracts, ToolRegistry)

    def test_async_and_generator_implementations_are_rejected(self) -> None:
        spec = ToolSpec("documents", "v1", frozenset({"read"}), DocumentArguments, resolve_resource)

        async def coroutine(request):
            return None

        def generator(request):
            yield None

        async def async_generator(request):
            yield None

        class AsyncCallable:
            async def __call__(self, request):
                return None

        for handler in (
            coroutine,
            generator,
            async_generator,
            AsyncCallable(),
            partial(coroutine),
            partial(generator),
            partial(async_generator),
        ):
            with self.subTest(handler=handler), self.assertRaises(RegistryError):
                ToolBinding(spec, handler)


if __name__ == "__main__":
    unittest.main()
