"""Private host adapter for the pinned ntfy trial; no production verifier."""

from contextvars import ContextVar
from urllib.parse import urlsplit

import requests
from pydantic import Field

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

_invocation = ContextVar("trusted_ntfy_invocation", default=None)


class Notification(ToolArguments):
    topic: str = Field(pattern=r"^(primary|secondary)$")
    message: str = Field(min_length=1, max_length=512)
    title: str = Field(min_length=1, max_length=64)


class Session:
    def __init__(self, identity):
        self.identity = identity
        self.evidence = object()

    def verify(self, authentication):
        return self.identity if authentication is self.evidence else None


def resource(*, action, arguments, identity):
    return Resource(kind="topic", identifier=arguments["topic"])


class Host:
    def __init__(self, directory, origin, password):
        parsed = urlsplit(origin)
        if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or not parsed.port:
            raise ValueError("loopback receiver required")
        self.origin = origin
        self.agent = Session(AgentIdentity(agent_id="sender", scope="trial"))
        self.human = Session(ApproverIdentity(approver_id="reviewer", scope="trial"))
        journal = SQLiteAuditJournal(directory / "audit.sqlite3")
        self.authority = ApprovalAuthority(
            journal=journal,
            audience="ntfy",
            approver_verifier=self.human,
            allowed_approvers=frozenset({self.human.identity}),
        )

        def deliver(request):
            args = request.arguments
            with requests.Session() as session:
                session.trust_env = False
                response = session.post(
                    f"{origin}/{args['topic']}",
                    data=args["message"].encode(),
                    headers={"Title": args["title"], "X-Operation-ID": request.request_id},
                    auth=("fixture", password),
                    allow_redirects=False,
                    timeout=2,
                )
            code = {200: ReceiptCode.CONFIRMED, 202: ReceiptCode.QUEUED, 403: ReceiptCode.REFUSED}[
                response.status_code
            ]
            return ConnectorReceipt(
                operation_id=response.headers["X-Operation-ID"],
                code=code,
                provider_reference=response.headers.get("X-Receipt"),
            )

        contract = ToolSpec("notify", "v1", frozenset({"send"}), Notification, resource)
        policy = load_policy("""schema_version: 1
policy_id: ntfy-trial
default: DENY
rules:
  - id: review-notification
    effect: REQUIRE_APPROVAL
    match:
      agents: [sender]
      scopes: [trial]
      tools: [notify]
      actions: [send]
      resource_kinds: [topic]
      resources: [primary, secondary]
""")
        self.executor = GuardedExecutor(
            policy,
            registry=ExecutableToolRegistry([ToolBinding(contract, deliver, require_receipt=True)]),
            journal=journal,
            audience="ntfy",
            identity_verifier=self.agent,
            approval_authority=self.authority,
        )

    def invoke(self, command, argv, request_id, reference=None):
        # The trusted host supplies correlation and evidence separately from CLI input.
        result = []
        token = _invocation.set((self, request_id, reference, result))
        try:
            code = command(argv)
        finally:
            _invocation.reset(token)
        return code, result[0] if result else None


def dispatch(message, title, config, **kwargs):
    invocation = _invocation.get()
    if invocation is None or not isinstance(config, dict) or set(kwargs) - {"retcode"}:
        return 1
    host, request_id, reference, result = invocation
    options = config.get("ntfy_sh", {})
    if (
        config.get("backends") != ["ntfy_sh"]
        or type(options) is not dict
        or set(options) != {"host", "topic"}
        or options["host"] != host.origin
    ):
        return 1
    topic = options["topic"]
    decision = host.executor.execute(
        {
            "request_id": request_id,
            "audience": "ntfy",
            "agent": host.agent.identity.model_dump(),
            "tool": "notify",
            "tool_revision": "v1",
            "action": "send",
            "resource": {"kind": "topic", "identifier": topic},
            "arguments": {"topic": topic, "message": message, "title": title},
        },
        authentication=host.agent.evidence,
        approval_reference=reference,
    )
    result.append(decision)
    return 0 if decision.status.value == "SUCCEEDED" else 1
