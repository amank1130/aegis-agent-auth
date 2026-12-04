from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import Field

from aegis import (
    AgentIdentity,
    FrozenObject,
    PolicyEngine,
    Resource,
    ToolArguments,
    ToolRegistry,
    ToolSpec,
    load_policy,
)

AUTHENTICATION = object()
IDENTITY = AgentIdentity(agent_id="reader", scope="demo")


class HostVerifier:
    def verify(self, authentication: object) -> AgentIdentity | None:
        return IDENTITY if authentication is AUTHENTICATION else None


class DocumentArguments(ToolArguments):
    document_id: str
    mode: Literal["read", "write"] = "read"
    enabled: bool = False
    limit: int = 10
    metadata: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)


def resolve_resource(*, action: str, arguments: FrozenObject, identity: AgentIdentity) -> Resource:
    return Resource(kind="document", identifier=arguments["document_id"])


def registry(resolver: Any = resolve_resource) -> ToolRegistry:
    return ToolRegistry(
        [ToolSpec("documents", "v1", frozenset({"read", "write"}), DocumentArguments, resolver)]
    )


def request(**updates: Any) -> dict[str, Any]:
    result: dict[str, Any] = {
        "request_id": "request-1",
        "audience": "test-host",
        "agent": {"agent_id": "reader", "scope": "demo"},
        "tool": "documents",
        "tool_revision": "v1",
        "action": "read",
        "resource": {"kind": "document", "identifier": "public"},
        "arguments": {"document_id": "public"},
    }
    result.update(updates)
    return result


def rule(effect: str = "ALLOW", rule_id: str = "read-public", **selectors: Any) -> dict[str, Any]:
    match = {
        "agents": ["reader"],
        "scopes": ["demo"],
        "tools": ["documents"],
        "actions": ["read"],
        "resource_kinds": ["document"],
        "resources": ["public"],
    }
    match.update(selectors)
    return {"id": rule_id, "effect": effect, "match": match}


def document(*rules: dict[str, Any]) -> dict[str, Any]:
    return {"schema_version": 1, "policy_id": "test", "default": "DENY", "rules": list(rules)}


def engine(*rules: dict[str, Any], **kwargs: Any) -> PolicyEngine:
    return PolicyEngine(
        load_policy(json.dumps(document(*rules))),
        registry=kwargs.pop("registry", registry()),
        audience="test-host",
        identity_verifier=kwargs.pop("identity_verifier", HostVerifier()),
        **kwargs,
    )
