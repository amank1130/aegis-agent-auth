"""Strict request contracts. Identity fields are claims until host verification."""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Annotated, Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    GetCoreSchemaHandler,
    GetJsonSchemaHandler,
    field_serializer,
    field_validator,
)
from pydantic.json_schema import JsonSchemaValue
from pydantic_core import CoreSchema, core_schema

MAX_ARGUMENT_BYTES = 32_768
MAX_ARGUMENT_NODES = 2_048
MAX_ARGUMENT_DEPTH = 16
MAX_STRING_LENGTH = 4_096
MIN_INTEGER = -(2**63)
MAX_INTEGER = 2**63 - 1

Identifier = Annotated[
    str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:/-]*$")
]
ResourceIdentifier = Annotated[str, Field(min_length=1, max_length=512)]
type Scalar = str | bool | int | None
type FrozenValue = Scalar | FrozenObject | tuple[FrozenValue, ...]


@dataclass(frozen=True, slots=True)
class FrozenObject(Mapping[str, FrozenValue]):
    """Deeply immutable JSON object; use from_dict to validate external data."""

    _items: tuple[tuple[str, FrozenValue], ...]

    @classmethod
    def __get_pydantic_core_schema__(
        cls, source_type: Any, handler: GetCoreSchemaHandler
    ) -> CoreSchema:
        # AuthorizationContext's before-validator performs bounded deep validation.
        return core_schema.is_instance_schema(cls)

    @classmethod
    def __get_pydantic_json_schema__(
        cls, schema: CoreSchema, handler: GetJsonSchemaHandler
    ) -> JsonSchemaValue:
        return {"type": "object", "additionalProperties": True}

    def __getitem__(self, key: str) -> FrozenValue:
        for item_key, value in self._items:
            if item_key == key:
                return value
        raise KeyError(key)

    def __iter__(self) -> Iterator[str]:
        return (key for key, _ in self._items)

    def __len__(self) -> int:
        return len(self._items)

    def to_dict(self) -> dict[str, Any]:
        def thaw(value: FrozenValue) -> Any:
            if isinstance(value, FrozenObject):
                return {key: thaw(item) for key, item in value._items}
            if isinstance(value, tuple):
                return [thaw(item) for item in value]
            return value

        return {key: thaw(value) for key, value in self._items}

    @classmethod
    def from_dict(cls, data: object) -> FrozenObject:
        nodes = 0

        def freeze(value: object, depth: int) -> FrozenValue:
            nonlocal nodes
            nodes += 1
            if nodes > MAX_ARGUMENT_NODES or depth > MAX_ARGUMENT_DEPTH:
                raise ValueError("ARGUMENT_LIMIT_EXCEEDED")
            if value is None or type(value) is bool:
                return value
            if type(value) is int:
                if not MIN_INTEGER <= value <= MAX_INTEGER:
                    raise ValueError("INTEGER_OUT_OF_RANGE")
                return value
            if type(value) is str:
                if len(value) > MAX_STRING_LENGTH:
                    raise ValueError("STRING_TOO_LONG")
                value.encode("utf-8", errors="strict")
                return value
            if type(value) is list:
                return tuple(freeze(item, depth + 1) for item in value)
            if type(value) is dict:
                if any(type(key) is not str or len(key) > 128 for key in value):
                    raise ValueError("INVALID_ARGUMENT_KEY")
                # Sorting also makes differently ordered mappings compare identically.
                return cls(tuple((key, freeze(value[key], depth + 1)) for key in sorted(value)))
            raise ValueError("UNSUPPORTED_ARGUMENT_TYPE")

        if type(data) is not dict:
            raise ValueError("ARGUMENTS_MUST_BE_AN_OBJECT")
        result = freeze(data, 0)
        assert isinstance(result, FrozenObject)
        encoded = json.dumps(result.to_dict(), ensure_ascii=False, separators=(",", ":"))
        if len(encoded.encode("utf-8")) > MAX_ARGUMENT_BYTES:
            raise ValueError("ARGUMENT_LIMIT_EXCEEDED")
        return result


class StrictModel(BaseModel):
    model_config = ConfigDict(
        strict=True,
        extra="forbid",
        frozen=True,
        validate_default=True,
        revalidate_instances="always",
        hide_input_in_errors=True,
        arbitrary_types_allowed=True,
    )


class AgentIdentity(StrictModel):
    agent_id: Identifier
    scope: Identifier


class Resource(StrictModel):
    kind: Identifier
    identifier: ResourceIdentifier

    @field_validator("identifier")
    @classmethod
    def validate_identifier(cls, value: str) -> str:
        if any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("INVALID_RESOURCE_IDENTIFIER")
        value.encode("utf-8", errors="strict")
        return value


class AuthorizationContext(StrictModel):
    request_id: Identifier
    audience: Identifier
    agent: AgentIdentity
    tool: Identifier
    tool_revision: Identifier
    action: Identifier
    resource: Resource
    arguments: FrozenObject = Field(repr=False)

    @field_validator("arguments", mode="before")
    @classmethod
    def freeze_arguments(cls, value: object) -> FrozenObject:
        if isinstance(value, FrozenObject):
            value = value.to_dict()
        return FrozenObject.from_dict(value)

    @field_serializer("arguments")
    def serialize_arguments(self, value: FrozenObject) -> dict[str, Any]:
        return value.to_dict()


class ToolArguments(StrictModel):
    """Subclass for a trusted tool's argument schema. Validators must be pure."""


class Decision(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class ReasonCode(StrEnum):
    EXPLICIT_DENY = "EXPLICIT_DENY"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    EXPLICIT_ALLOW = "EXPLICIT_ALLOW"
    NO_MATCH = "NO_MATCH"
    INVALID_REQUEST = "INVALID_REQUEST"
    UNVERIFIED_IDENTITY = "UNVERIFIED_IDENTITY"
    IDENTITY_MISMATCH = "IDENTITY_MISMATCH"
    TASK_REQUIRES_APPROVAL = "TASK_REQUIRES_APPROVAL"
    WRONG_TASK_SCOPE = "WRONG_TASK_SCOPE"
    WRONG_AUDIENCE = "WRONG_AUDIENCE"
    UNKNOWN_TOOL = "UNKNOWN_TOOL"
    TOOL_REVISION_MISMATCH = "TOOL_REVISION_MISMATCH"
    UNKNOWN_ACTION = "UNKNOWN_ACTION"
    INVALID_ARGUMENTS = "INVALID_ARGUMENTS"
    RESOURCE_MISMATCH = "RESOURCE_MISMATCH"
    INTERNAL_ERROR = "INTERNAL_ERROR"


class DecisionResult(StrictModel):
    decision: Decision
    reason: ReasonCode
    matched_rule_ids: tuple[str, ...] = ()
