"""Bounded, deliberately restricted YAML parsing; no file or network access."""

from __future__ import annotations

import re
from collections.abc import Callable, Hashable
from typing import Any

import yaml
from yaml.nodes import MappingNode, Node
from yaml.tokens import (
    AliasToken,
    AnchorToken,
    BlockEndToken,
    BlockMappingStartToken,
    BlockSequenceStartToken,
    DirectiveToken,
    FlowMappingEndToken,
    FlowMappingStartToken,
    FlowSequenceEndToken,
    FlowSequenceStartToken,
    ScalarToken,
    TagToken,
)

from aegis.errors import PolicyValidationError
from aegis.policy.schema import PolicyDocument

MAX_POLICY_BYTES = 65_536
MAX_POLICY_TOKENS = 8_192
MAX_POLICY_DEPTH = 24
MAX_POLICY_SCALAR_LENGTH = 4_096
_INTEGER = re.compile(r"-?(?:0|[1-9][0-9]*)\Z")
_PLAIN_STRING = re.compile(r"[A-Za-z_/][A-Za-z0-9_./:@+-]*\Z")
_AMBIGUOUS_WORDS = {"yes", "no", "on", "off", "y", "n", "none", "null", "true", "false"}


class _RestrictedLoader(yaml.SafeLoader):
    # Do not mutate SafeLoader's globally shared resolvers.
    yaml_implicit_resolvers: dict[str | None, list[tuple[str, re.Pattern[str]]]] = {}

    def construct_mapping(self, node: MappingNode, deep: bool = False) -> dict[Hashable, Any]:
        mapping: dict[Hashable, Any] = {}
        # PyYAML's stubs leave construct_object untyped; constrain its call here.
        construct: Callable[[Node, bool], Any] = self.construct_object
        for key_node, value_node in node.value:
            key = construct(key_node, deep)
            if type(key) is not str or key == "<<" or key in mapping:
                raise PolicyValidationError("DUPLICATE_OR_INVALID_KEY")
            mapping[key] = construct(value_node, deep)
        return mapping


for _initial in "tf":
    _RestrictedLoader.yaml_implicit_resolvers[_initial] = [
        ("tag:yaml.org,2002:bool", re.compile(r"(?:true|false)\Z"))
    ]
_RestrictedLoader.yaml_implicit_resolvers["n"] = [("tag:yaml.org,2002:null", re.compile(r"null\Z"))]
for _initial in "-0123456789":
    _RestrictedLoader.yaml_implicit_resolvers[_initial] = [("tag:yaml.org,2002:int", _INTEGER)]


def _check_tokens(text: str) -> None:
    depth = 0
    starts = (
        BlockMappingStartToken,
        BlockSequenceStartToken,
        FlowMappingStartToken,
        FlowSequenceStartToken,
    )
    ends = (BlockEndToken, FlowMappingEndToken, FlowSequenceEndToken)
    for count, token in enumerate(yaml.scan(text, Loader=_RestrictedLoader), 1):
        if count > MAX_POLICY_TOKENS:
            raise PolicyValidationError("POLICY_TOKEN_LIMIT")
        if isinstance(token, (AliasToken, AnchorToken, TagToken, DirectiveToken)):
            raise PolicyValidationError("UNSUPPORTED_YAML_CONSTRUCT")
        if isinstance(token, starts):
            depth += 1
            if depth > MAX_POLICY_DEPTH:
                raise PolicyValidationError("POLICY_DEPTH_LIMIT")
        elif isinstance(token, ends):
            depth -= 1
        elif isinstance(token, ScalarToken):
            if len(token.value) > MAX_POLICY_SCALAR_LENGTH:
                raise PolicyValidationError("POLICY_SCALAR_LIMIT")
            if token.plain:
                value = token.value
                if value in {"true", "false", "null"} or _INTEGER.fullmatch(value):
                    continue
                if value.lower() in _AMBIGUOUS_WORDS or not _PLAIN_STRING.fullmatch(value):
                    raise PolicyValidationError("AMBIGUOUS_PLAIN_SCALAR")


def load_policy(source: str | bytes) -> PolicyDocument:
    """Parse one UTF-8 policy. Any failure raises a sanitized validation error."""
    try:
        if type(source) is bytes:
            if len(source) > MAX_POLICY_BYTES:
                raise PolicyValidationError("POLICY_SIZE_LIMIT")
            text = source.decode("utf-8", errors="strict")
        elif type(source) is str:
            if len(source) > MAX_POLICY_BYTES or len(source.encode("utf-8")) > MAX_POLICY_BYTES:
                raise PolicyValidationError("POLICY_SIZE_LIMIT")
            text = source
        else:
            raise PolicyValidationError("INVALID_POLICY_INPUT")
        _check_tokens(text)
        document = yaml.load(text, Loader=_RestrictedLoader)
        return PolicyDocument.model_validate(document, strict=True)
    except PolicyValidationError:
        raise
    except Exception:
        # Parser/validator exceptions can embed secrets and entire source lines.
        raise PolicyValidationError() from None
