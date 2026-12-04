"""Version 1 policy schema; selectors are required and have no implicit wildcard."""

from __future__ import annotations

import re
from typing import Annotated, Literal

from pydantic import Field, StrictBool, StrictInt, StrictStr, field_validator, model_validator

from aegis.models import MAX_INTEGER, MIN_INTEGER, Identifier, StrictModel

Selector = Annotated[str, Field(min_length=1, max_length=512)]
ConditionScalar = StrictStr | StrictBool | StrictInt | None


def sequence(value: object) -> tuple[object, ...]:
    if not isinstance(value, (list, tuple)) or type(value) not in (list, tuple):
        raise ValueError("EXPECTED_SEQUENCE")
    return tuple(value)


class RuleMatch(StrictModel):
    agents: tuple[Selector, ...] = Field(min_length=1, max_length=64)
    scopes: tuple[Selector, ...] = Field(min_length=1, max_length=64)
    tools: tuple[Selector, ...] = Field(min_length=1, max_length=64)
    actions: tuple[Selector, ...] = Field(min_length=1, max_length=64)
    resource_kinds: tuple[Selector, ...] = Field(min_length=1, max_length=64)
    resources: tuple[Selector, ...] = Field(min_length=1, max_length=64)

    @field_validator("*", mode="before")
    @classmethod
    def validate_selectors(cls, value: object) -> tuple[str, ...]:
        items = sequence(value)
        selectors: list[str] = []
        for item in items:
            if not isinstance(item, str) or type(item) is not str:
                raise ValueError("INVALID_SELECTOR")
            selectors.append(item)
        if len(set(items)) != len(items) or ("*" in items and len(items) != 1):
            raise ValueError("DUPLICATE_OR_REDUNDANT_SELECTOR")
        for item in selectors:
            if "*" in item and item != "*":
                raise ValueError("PARTIAL_WILDCARDS_UNSUPPORTED")
            if any(ord(char) < 32 or ord(char) == 127 for char in item):
                raise ValueError("INVALID_SELECTOR")
            item.encode("utf-8", errors="strict")
        return tuple(selectors)


class ConditionBase(StrictModel):
    path: Annotated[str, Field(min_length=1, max_length=512)]

    @field_validator("path")
    @classmethod
    def validate_pointer(cls, value: str) -> str:
        if not value.startswith("/") or len(value.split("/")) > 17:
            raise ValueError("INVALID_JSON_POINTER")
        if re.search(r"~(?![01])", value):
            raise ValueError("INVALID_JSON_POINTER")
        return value

    @staticmethod
    def validate_scalar(value: object) -> object:
        if type(value) is int and not MIN_INTEGER <= value <= MAX_INTEGER:
            raise ValueError("INTEGER_OUT_OF_RANGE")
        if type(value) is str:
            if len(value) > 4096:
                raise ValueError("STRING_TOO_LONG")
            value.encode("utf-8", errors="strict")
        return value


class EqualsCondition(ConditionBase):
    operator: Literal["eq"]
    value: ConditionScalar

    @field_validator("value")
    @classmethod
    def check_value(cls, value: ConditionScalar) -> ConditionScalar:
        cls.validate_scalar(value)
        return value


class InCondition(ConditionBase):
    operator: Literal["in"]
    values: tuple[ConditionScalar, ...] = Field(min_length=1, max_length=32)

    @field_validator("values", mode="before")
    @classmethod
    def check_values(cls, value: object) -> tuple[object, ...]:
        return sequence(value)

    @field_validator("values")
    @classmethod
    def check_scalars(cls, values: tuple[ConditionScalar, ...]) -> tuple[ConditionScalar, ...]:
        for value in values:
            cls.validate_scalar(value)
        return values


Condition = Annotated[EqualsCondition | InCondition, Field(discriminator="operator")]


class Rule(StrictModel):
    id: Identifier
    effect: Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]
    match: RuleMatch
    conditions: tuple[Condition, ...] = Field(default=(), max_length=32)

    @field_validator("conditions", mode="before")
    @classmethod
    def check_conditions(cls, value: object) -> tuple[object, ...]:
        return sequence(value)


class PolicyDocument(StrictModel):
    schema_version: Literal[1]
    policy_id: Identifier
    default: Literal["DENY"]
    rules: tuple[Rule, ...] = Field(max_length=256)

    @field_validator("schema_version", mode="before")
    @classmethod
    def check_version(cls, value: object) -> object:
        if type(value) is not int:
            raise ValueError("INVALID_SCHEMA_VERSION")
        return value

    @field_validator("rules", mode="before")
    @classmethod
    def check_rules(cls, value: object) -> tuple[object, ...]:
        return sequence(value)

    @model_validator(mode="after")
    def unique_rule_ids(self) -> PolicyDocument:
        ids = [rule.id for rule in self.rules]
        if len(set(ids)) != len(ids):
            raise ValueError("DUPLICATE_RULE_ID")
        return self
