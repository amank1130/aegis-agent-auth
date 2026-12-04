"""Local decision-only example. No tool is implemented or invoked."""

from pathlib import Path
from typing import Literal

from aegis import (
    AgentIdentity,
    AuthorizationContext,
    FrozenObject,
    PolicyEngine,
    Resource,
    ToolArguments,
    ToolRegistry,
    ToolSpec,
    load_policy,
)


class ReadArguments(ToolArguments):
    document_id: str
    mode: Literal["read"] = "read"


def resolve_resource(*, action: str, arguments: FrozenObject, identity: AgentIdentity) -> Resource:
    identifier = arguments["document_id"]
    assert isinstance(identifier, str)
    return Resource(kind="document", identifier=identifier)


class ExampleHostVerifier:
    """In-memory fixture. Replace with real host authentication in an adapter."""

    def __init__(self, trusted_session: object) -> None:
        self._trusted_session = trusted_session

    def verify(self, authentication: object) -> AgentIdentity | None:
        if authentication is self._trusted_session:
            return AgentIdentity(agent_id="reader", scope="demo")
        return None


def main() -> None:
    policy = load_policy((Path(__file__).parent / "policies" / "read_only.yaml").read_bytes())
    registry = ToolRegistry(
        [ToolSpec("documents", "v1", frozenset({"read"}), ReadArguments, resolve_resource)]
    )
    # This object represents trusted host evidence, never an agent-provided flag.
    host_session = object()
    engine = PolicyEngine(
        policy,
        registry=registry,
        audience="local-example",
        identity_verifier=ExampleHostVerifier(host_session),
    )
    context = AuthorizationContext.model_validate(
        {
            "request_id": "example-1",
            "audience": "local-example",
            "agent": {"agent_id": "reader", "scope": "demo"},
            "tool": "documents",
            "tool_revision": "v1",
            "action": "read",
            "resource": {"kind": "document", "identifier": "public"},
            "arguments": {"document_id": "public"},
        }
    )
    print(engine.evaluate(context, authentication=host_session).model_dump_json())
    print(engine.evaluate(context).model_dump_json())


if __name__ == "__main__":
    main()
