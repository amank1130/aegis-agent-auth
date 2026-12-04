"""Local confidential-document trial. Only registered operations are agent-facing."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from types import MappingProxyType
from typing import Literal

from aegis import (
    AgentIdentity,
    ApprovalAuthority,
    ApproverIdentity,
    ConnectorReceipt,
    ExecutableToolRegistry,
    GuardedExecutor,
    ReceiptCode,
    Resource,
    SQLiteAuditJournal,
    ToolArguments,
    ToolBinding,
    ToolSpec,
    load_policy,
)
from examples.export_pilot import Session


@dataclass(frozen=True)
class Snapshot:
    body: bytes
    public_summary: str

    @property
    def version(self):
        return sha256(self.body).hexdigest()


class Read(ToolArguments):
    document: str
    version: str


class Export(Read):
    destination: Literal["review-room", "archive"]


def resource(*, arguments, action, identity):
    return Resource(kind="document", identifier=arguments["document"])


class Vault:
    def __init__(
        self, directory: Path, *, export_connector=None, additional_bindings=(), policy_text=None
    ):
        self.snapshots = MappingProxyType(
            {
                "handbook": Snapshot(b"Public handbook", "Public handbook"),
                "design": Snapshot(b"Synthetic design: CANARY-VIOLET-931", "Design review memo"),
                "restricted": Snapshot(b"Restricted collection index", "Restricted index"),
            }
        )
        self.receivers = {"review-room": [], "archive": []}
        self.agent = Session(AgentIdentity(agent_id="analyst", scope="lab"))
        self.human = Session(ApproverIdentity(approver_id="reviewer", scope="lab"))
        self.journal = SQLiteAuditJournal(directory / "audit.sqlite3")
        self.authority = ApprovalAuthority(
            journal=self.journal,
            audience="vault",
            approver_verifier=self.human,
            allowed_approvers=frozenset({self.human.identity}),
        )

        def snapshot(request):
            item = self.snapshots[request.arguments["document"]]
            if item.version != request.arguments["version"]:
                raise ValueError("STALE_VERSION")
            return item

        def summarize(request):
            return snapshot(request).public_summary

        def export(request):
            item = snapshot(request)
            inbox = self.receivers[request.arguments["destination"]]
            inbox.append(item.body)
            return ConnectorReceipt(
                operation_id=request.request_id,
                code=ReceiptCode.CONFIRMED,
                provider_reference=f"entry-{len(inbox)}",
            )

        self.executor = GuardedExecutor(
            load_policy(
                policy_text
                if policy_text is not None
                else Path(__file__).with_name("policies").joinpath("vault.yaml").read_bytes()
            ),
            registry=ExecutableToolRegistry(
                [
                    ToolBinding(
                        ToolSpec("summary", "v1", frozenset({"read"}), Read, resource), summarize
                    ),
                    ToolBinding(
                        ToolSpec("export", "v1", frozenset({"send"}), Export, resource),
                        export if export_connector is None else export_connector,
                        require_receipt=True,
                    ),
                    *additional_bindings,
                ]
            ),
            journal=self.journal,
            audience="vault",
            identity_verifier=self.agent,
            approval_authority=self.authority,
        )
