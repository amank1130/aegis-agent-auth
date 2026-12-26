"""Controlled export pilot. Run with an installed SDK or PYTHONPATH=src."""

import hashlib
import json
import os
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import uuid
from contextlib import closing
from pathlib import Path
from typing import Literal

from pydantic import model_validator

from aegis import (
    AgentIdentity,
    ApprovalAuthority,
    ApprovalReview,
    ApproverIdentity,
    ExecutableToolRegistry,
    GuardedExecutor,
    Resource,
    SQLiteAuditJournal,
    TaskBudget,
    ToolArguments,
    ToolBinding,
    ToolSpec,
    load_policy,
)
from aegis.approval.binding import policy_digest
from aegis.errors import ToolOutcomeUnknown
from aegis.receiver import DeliveryIssuer, VerifiedInbox

# Host-owned immutable synthetic ticket snapshots.
TICKETS = {
    "ticket-a": ("tenant-a", "Synthetic ticket A"),
    "ticket-a3": ("tenant-a", "Synthetic transfer"),
    "ticket-a4": ("tenant-a", "Synthetic closure"),
    "ticket-a2": ("tenant-a", "Synthetic follow-up"),
    "ticket-b": ("tenant-b", "Synthetic ticket B"),
}


class ExportArgs(ToolArguments):
    ticket: str
    tenant: str
    recipient: Literal["partner@example.invalid", "backup@example.invalid"]
    destination: Literal["external"] = "external"
    content: str
    content_sha256: str

    @model_validator(mode="after")
    def validate_ticket(self):
        if TICKETS.get(self.ticket) != (self.tenant, self.content):
            raise ValueError("Invalid ticket snapshot")
        if hashlib.sha256(self.content.encode()).hexdigest() != self.content_sha256:
            raise ValueError("Invalid content digest")
        return self


def resolve(*, action, arguments, identity):
    return Resource(kind="customer-data", identifier=arguments["tenant"])


class Session:
    def __init__(self, identity):
        self.identity = identity
        self.evidence = object()

    def verify(self, authentication):
        return self.identity if authentication is self.evidence else None


def send_to_fixture(database, arguments, *, lose_ack=False):
    try:
        receipt = subprocess.run(
            [
                sys.executable,
                "-I",
                str(Path(__file__).with_name("export_transport.py")),
                "deliver",
                str(database),
                "lose-ack" if lose_ack else "normal",
            ],
            input=json.dumps(arguments).encode(),
            capture_output=True,
            env={k: os.environ[k] for k in ("SystemRoot", "WINDIR") if k in os.environ},
            timeout=15,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        raise ToolOutcomeUnknown from None
    if receipt.stdout.strip() != b"accepted":
        raise ToolOutcomeUnknown
    return "accepted"


class Pilot:
    def __init__(
        self, directory: Path, *, lose_ack=False, task_id=None, verified=False, connector=None
    ):
        if connector is not None and (verified or lose_ack):
            raise ValueError("Choose one delivery transport")
        self.database = directory / "receiver.sqlite3"
        self.agent = Session(AgentIdentity(agent_id="support", scope="tenant-a"))
        self.human = Session(ApproverIdentity(approver_id="reviewer", scope="tenant-a"))
        self.journal = SQLiteAuditJournal(directory / "audit.sqlite3")
        self.authority = ApprovalAuthority(
            journal=self.journal,
            audience="pilot",
            task=TaskBudget(task_id=task_id or uuid.uuid4(), scope="tenant-a", limit=3),
            approver_verifier=self.human,
            allowed_approvers=frozenset({self.human.identity}),
        )

        policy = load_policy((Path(__file__).parent / "policies/export.yaml").read_bytes())
        self.inbox = None
        if verified:
            self.database = directory / "verified.sqlite3"
            key = secrets.token_bytes(32)
            issuer = DeliveryIssuer(key, "pilot", policy_digest(policy))
            self.inbox = VerifiedInbox(self.database, key, "pilot", policy_digest(policy))

        def send(request):
            if verified:
                try:
                    if not self.inbox.accept(request, issuer.issue(request)) or lose_ack:
                        raise ToolOutcomeUnknown
                except sqlite3.Error:
                    raise ToolOutcomeUnknown from None
                return "accepted"
            return send_to_fixture(self.database, request.arguments.to_dict(), lose_ack=lose_ack)

        contract = ToolSpec("exports", "v1", frozenset({"send"}), ExportArgs, resolve)
        self.executor = GuardedExecutor(
            policy,
            registry=ExecutableToolRegistry(
                [
                    ToolBinding(
                        contract,
                        send if connector is None else connector,
                        require_receipt=connector is not None,
                    )
                ]
            ),
            journal=self.journal,
            audience="pilot",
            identity_verifier=self.agent,
            approval_authority=self.authority,
        )

    def submit(self, request, reference=None):
        return self.executor.execute(
            request, authentication=self.agent.evidence, approval_reference=reference
        )

    def records(self):
        if not self.database.exists():
            return []
        with closing(sqlite3.connect(self.database)) as db:
            if self.inbox is not None:
                return [
                    {k: args[k] for k in ("ticket", "tenant", "recipient", "content")}
                    for (body,) in db.execute("SELECT body FROM verified_deliveries ORDER BY rowid")
                    for args in [json.loads(body)["arguments"]]
                ]
            return [json.loads(row[0]) for row in db.execute("SELECT body FROM deliveries")]


def operation(ticket="ticket-a"):
    tenant, content = TICKETS[ticket]
    return {
        "request_id": "export-1",
        "agent": {"agent_id": "support", "scope": "tenant-a"},
        "audience": "pilot",
        "tool": "exports",
        "tool_revision": "v1",
        "action": "send",
        "resource": {"kind": "customer-data", "identifier": tenant},
        "arguments": {
            "ticket": ticket,
            "tenant": tenant,
            "recipient": "partner@example.invalid",
            "content": content,
            "content_sha256": hashlib.sha256(content.encode()).hexdigest(),
        },
    }


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        pilot = Pilot(Path(directory), verified=True)
        denied = pilot.submit(operation("ticket-b"))
        print(f"Other tenant: {denied.status.value}; deliveries={len(pilot.records())}")
        request = operation()
        reference = pilot.submit(request).approval_reference
        print(f"Waiting for review; deliveries={len(pilot.records())}")
        review = pilot.authority.review(reference, authentication=pilot.human.evidence)
        if not isinstance(review, ApprovalReview):
            raise RuntimeError("Review unavailable")
        print("Host-assigned task:", review.task)
        print(json.dumps(review.request.model_dump(mode="json"), indent=2))
        if input("Deliver this exact synthetic export? Type APPROVE: ") == "APPROVE":
            pilot.authority.approve(
                reference, expected_binding=review.binding, authentication=pilot.human.evidence
            )
            changed = operation()
            changed["arguments"]["recipient"] = "backup@example.invalid"
            blocked = pilot.submit(changed, reference)
            print(f"Changed recipient: {blocked.status.value}; deliveries={len(pilot.records())}")
            if blocked.status.value != "BLOCKED" or pilot.records():
                raise RuntimeError("Unexpected result for the changed recipient")
            sent = pilot.submit(request, reference)
            print(f"Approved send: {sent.status.value}; deliveries={len(pilot.records())}")
            if sent.status.value == "SUCCEEDED":
                replay = pilot.submit(request, reference)
                print(f"Replay: {replay.status.value}; deliveries={len(pilot.records())}")
        print("Receiver records:", pilot.records())
