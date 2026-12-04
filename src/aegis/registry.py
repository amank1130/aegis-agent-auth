"""Trusted contracts and explicit implementation bindings, without invocation."""

from __future__ import annotations

import inspect
from collections.abc import Iterable
from dataclasses import dataclass
from types import MappingProxyType
from typing import Protocol

from pydantic import TypeAdapter, ValidationError

from aegis.errors import RegistryError, RequestPreparationError
from aegis.models import (
    AgentIdentity,
    AuthorizationContext,
    FrozenObject,
    Identifier,
    Resource,
    ToolArguments,
)


class IdentityVerifier(Protocol):
    def verify(self, authentication: object) -> AgentIdentity | None:
        """Authenticate host-provided evidence; never just echo request claims."""
        ...


class ResourceResolver(Protocol):
    def __call__(
        self, *, action: str, arguments: FrozenObject, identity: AgentIdentity
    ) -> Resource:
        """Purely resolve the resource targeted by effective arguments."""
        ...


@dataclass(frozen=True, slots=True)
class ToolSpec:
    tool_id: str
    revision: str
    actions: frozenset[str]
    argument_schema: type[ToolArguments]
    resource_resolver: ResourceResolver

    def __post_init__(self) -> None:
        identifier = TypeAdapter(Identifier)
        try:
            identifier.validate_python(self.tool_id, strict=True)
            identifier.validate_python(self.revision, strict=True)
            if type(self.actions) is not frozenset or not self.actions:
                raise ValueError
            for action in self.actions:
                identifier.validate_python(action, strict=True)
            if not isinstance(self.argument_schema, type) or not issubclass(
                self.argument_schema, ToolArguments
            ):
                raise ValueError
            config = self.argument_schema.model_config
            if config.get("strict") is not True or config.get("extra") != "forbid":
                raise ValueError
            if config.get("validate_default") is not True or not callable(self.resource_resolver):
                raise ValueError
        except (ValidationError, ValueError, TypeError):
            raise RegistryError("INVALID_TOOL_REGISTRATION") from None


class ToolRegistry:
    """Immutable snapshot of host registrations. No execute or invoke method."""

    def __init__(self, tools: Iterable[ToolSpec] = ()) -> None:
        entries: dict[str, ToolSpec] = {}
        for tool in tools:
            if type(tool) is not ToolSpec or tool.tool_id in entries:
                raise RegistryError("INVALID_OR_DUPLICATE_TOOL")
            entries[tool.tool_id] = tool
        self._tools = MappingProxyType(entries)

    def prepare(self, request: AuthorizationContext) -> AuthorizationContext:
        spec = self._tools.get(request.tool)
        if spec is None:
            raise RequestPreparationError("UNKNOWN_TOOL")
        if request.tool_revision != spec.revision:
            raise RequestPreparationError("TOOL_REVISION_MISMATCH")
        if request.action not in spec.actions:
            raise RequestPreparationError("UNKNOWN_ACTION")
        try:
            parsed = spec.argument_schema.model_validate(request.arguments.to_dict(), strict=True)
            arguments = FrozenObject.from_dict(parsed.model_dump(mode="python", warnings="error"))
        except (ValidationError, ValueError, TypeError):
            raise RequestPreparationError("INVALID_ARGUMENTS") from None
        resource = Resource.model_validate(
            spec.resource_resolver(
                action=request.action, arguments=arguments, identity=request.agent
            )
        )
        if resource != request.resource:
            raise RequestPreparationError("RESOURCE_MISMATCH")
        return AuthorizationContext.model_validate({**request.model_dump(), "arguments": arguments})


class ToolImplementation(Protocol):
    def __call__(self, request: AuthorizationContext) -> object:
        """Run one synchronous tool using the authorized, frozen effective request."""
        ...


@dataclass(frozen=True, slots=True)
class ToolBinding:
    contract: ToolSpec
    implementation: ToolImplementation
    require_receipt: bool = False

    def __post_init__(self) -> None:
        if type(self.require_receipt) is not bool:
            raise RegistryError("INVALID_RECEIPT_CONFIGURATION")
        if type(self.contract) is not ToolSpec or not callable(self.implementation):
            raise RegistryError("INVALID_TOOL_BINDING")
        targets = (self.implementation, type(self.implementation).__call__)
        for target in targets:
            # Inspect the original first: functools.partial preserves deferred kinds.
            if (
                inspect.iscoroutinefunction(target)
                or inspect.isgeneratorfunction(target)
                or inspect.isasyncgenfunction(target)
            ):
                raise RegistryError("SYNCHRONOUS_TOOL_REQUIRED")


class ExecutableToolRegistry:
    """Host-owned immutable bindings. Only GuardedExecutor invokes handlers.

    The original contract-only ToolRegistry and ToolSpec APIs remain unchanged.
    Never expose binding objects or tool credentials to an untrusted agent.
    """

    def __init__(self, bindings: Iterable[ToolBinding] = ()) -> None:
        entries: dict[str, ToolBinding] = {}
        for binding in bindings:
            if type(binding) is not ToolBinding or binding.contract.tool_id in entries:
                raise RegistryError("INVALID_OR_DUPLICATE_BINDING")
            entries[binding.contract.tool_id] = binding
        self._bindings = MappingProxyType(entries)
        self._contracts = ToolRegistry(binding.contract for binding in entries.values())

    @property
    def contracts(self) -> ToolRegistry:
        return self._contracts

    def _binding(self, tool_id: str) -> ToolBinding:
        return self._bindings[tool_id]
