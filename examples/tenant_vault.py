"""Two-tenant export fixture with host-owned sessions, paths, and live access checks."""

from hashlib import sha256
from pathlib import Path
from threading import RLock
from typing import Literal
from uuid import uuid4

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


class Sessions:
    def __init__(self):
        self.identities = {}

    def issue(self, identity):
        token = object()
        self.identities[token] = identity
        return token

    def verify(self, evidence):
        return self.identities.get(evidence)


class Export(ToolArguments):
    document: Literal["design"]
    version: str
    destination: Literal["alpha-inbox", "beta-inbox"]


def resource(*, arguments, action, identity):
    if arguments["destination"] != f"{identity.scope}-inbox":
        raise ValueError("FOREIGN_DESTINATION")
    return Resource(kind="vault", identifier=identity.scope)


class TenantVault:
    def __init__(self, root: Path):
        self.agents, self.reviewers = Sessions(), Sessions()
        self.sessions, self.review_sessions, self.locks = {}, {}, {}
        self.sources, self.inboxes = {}, {}
        operators = []
        for tenant in ("alpha", "beta"):
            directory = root / tenant
            directory.mkdir()
            self.sources[tenant] = directory / "design"
            self.inboxes[tenant] = directory / "inbox"
            self.inboxes[tenant].mkdir()
            self.locks[tenant] = RLock()
            self.sessions[tenant] = self.agents.issue(
                AgentIdentity(agent_id="analyst", scope=tenant)
            )
            operator = ApproverIdentity(approver_id="reviewer", scope=tenant)
            operators.append(operator)
            self.review_sessions[tenant] = self.reviewers.issue(operator)

        self.journal = journal = SQLiteAuditJournal(root / "audit.sqlite3")
        self.authority = ApprovalAuthority(
            journal=journal,
            audience="tenant-vault",
            approver_verifier=self.reviewers,
            allowed_approvers=frozenset(operators),
        )

        def deliver(request):
            tenant = request.agent.scope
            body = self.sources[tenant].read_bytes()
            if sha256(body).hexdigest() != request.arguments["version"]:
                return ConnectorReceipt(
                    operation_id=request.request_id, code=ReceiptCode.VERSION_UNAVAILABLE
                )
            # Host-owned destinations and filenames; no path components from the caller.
            entry = uuid4().hex
            with (self.inboxes[tenant] / entry).open("xb") as receiver:
                receiver.write(body)
            return ConnectorReceipt(
                operation_id=request.request_id,
                code=ReceiptCode.CONFIRMED,
                provider_reference=entry,
            )

        spec = ToolSpec("exports", "v1", frozenset({"send"}), Export, resource)
        self.executor = GuardedExecutor(
            load_policy("""schema_version: 1
policy_id: tenant-exports
default: DENY
rules:
  - id: reviewed
    effect: REQUIRE_APPROVAL
    match:
      agents: [analyst]
      scopes: [alpha, beta]
      tools: [exports]
      actions: [send]
      resource_kinds: [vault]
      resources: [alpha, beta]
"""),
            registry=ExecutableToolRegistry([ToolBinding(spec, deliver, require_receipt=True)]),
            journal=journal,
            audience="tenant-vault",
            identity_verifier=self.agents,
            approval_authority=self.authority,
        )

    def revoke(self, tenant):
        with self.locks[tenant]:
            self.agents.identities.pop(self.sessions[tenant], None)

    def submit(self, request, evidence, reference=None):
        identity = self.agents.verify(evidence)
        if identity is None:
            return self.executor.execute(
                request, authentication=evidence, approval_reference=reference
            )
        # Revocation and delivery serialize per tenant. The executor re-verifies inside the lock.
        with self.locks[identity.scope]:
            return self.executor.execute(
                request, authentication=evidence, approval_reference=reference
            )
