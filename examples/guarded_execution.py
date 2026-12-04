"""Synthetic local execution. Writes only a workspace audit database."""

import json
from pathlib import Path

from evaluate_policy import ExampleHostVerifier, ReadArguments, resolve_resource

from aegis import (
    AuthorizationContext,
    ExecutableToolRegistry,
    GuardedExecutor,
    SQLiteAuditJournal,
    ToolBinding,
    ToolSpec,
    load_policy,
)


def synthetic_read(context: AuthorizationContext) -> object:
    return {"document_id": context.arguments["document_id"], "text": "synthetic content"}


def main() -> None:
    workspace = Path(__file__).resolve().parents[1]
    directory = workspace / ".verification"
    directory.mkdir(exist_ok=True)
    journal = SQLiteAuditJournal(directory / "example-audit.sqlite3")
    policy = load_policy((workspace / "examples/policies/read_only.yaml").read_bytes())
    registry = ExecutableToolRegistry(
        [
            ToolBinding(
                ToolSpec("documents", "v1", frozenset({"read"}), ReadArguments, resolve_resource),
                synthetic_read,
            )
        ]
    )
    session = object()
    verifier = ExampleHostVerifier(session)
    executor = GuardedExecutor(
        policy,
        registry=registry,
        journal=journal,
        audience="local-example",
        identity_verifier=verifier,
    )
    request = {
        "request_id": "example-1",
        "audience": "local-example",
        "agent": {"agent_id": "reader", "scope": "demo"},
        "tool": "documents",
        "tool_revision": "v1",
        "action": "read",
        "resource": {"kind": "document", "identifier": "public"},
        "arguments": {"document_id": "public"},
    }
    allowed = executor.execute(request, authentication=session)
    blocked = executor.execute(request)
    conditional = policy.model_dump(mode="json")
    conditional["rules"][0]["effect"] = "REQUIRE_APPROVAL"
    approval_executor = GuardedExecutor(
        load_policy(json.dumps(conditional)),
        registry=registry,
        journal=journal,
        audience="local-example",
        identity_verifier=verifier,
    )
    pending = approval_executor.execute(request, authentication=session)
    for result in (allowed, blocked, pending):
        print(
            json.dumps(
                {
                    "status": result.status.value,
                    "reason": result.reason.value,
                    "authorization": result.authorization.decision.value,
                    "authorization_reason": result.authorization.reason.value,
                }
            )
        )
    # Exported records contain only safe codes, generated IDs and keyed references.
    print(f"Durable audit events: {len(journal.read_events())}")


if __name__ == "__main__":
    main()
