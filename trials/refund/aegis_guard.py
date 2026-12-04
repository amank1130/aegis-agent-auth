"""AEGIS integration for the same checkout and immutable refund contract."""

from checkout import ORDERS, MissingReceipt, Refund

from aegis import (
    AgentIdentity,
    ApprovalAuthority,
    ApprovalReview,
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
from aegis.errors import ToolOutcomeUnknown


class Arguments(ToolArguments):
    order: str
    cents: int
    operation_id: str


class Verifier:
    def __init__(self, session, identity):
        self.session, self.identity = session, identity

    def verify(self, session):
        return self.identity if session is self.session else None


def resource(*, arguments, action, identity):
    return Resource(kind="customer", identifier=ORDERS[arguments["order"]])


class Guard:
    def __init__(self, directory, checkout, agent_id="agent"):
        journal = SQLiteAuditJournal(directory / "guard.sqlite3")
        operator = ApproverIdentity(approver_id="reviewer", scope="customer-a")
        self.authority = ApprovalAuthority(
            journal=journal,
            audience="checkout",
            approver_verifier=Verifier(checkout.reviewer, operator),
            allowed_approvers=frozenset({operator}),
        )

        def refund(context):
            try:
                req = Refund(**context.arguments.to_dict())
                outcome = checkout.refund(req)
            except MissingReceipt:
                raise ToolOutcomeUnknown from None

            code = {
                None: ReceiptCode.CONFIRMED,
                "POSTED": ReceiptCode.CONFIRMED,
                "ALREADY_POSTED": ReceiptCode.ALREADY_CONFIRMED,
                "REFUND_LIMIT": ReceiptCode.LIMIT_REACHED,
                "OPERATION_CONFLICT": ReceiptCode.CONFLICT,
            }[outcome]
            reference = (
                checkout.lookup(req)
                if code in (ReceiptCode.CONFIRMED, ReceiptCode.ALREADY_CONFIRMED)
                else None
            )
            return ConnectorReceipt(
                operation_id=req.operation_id, code=code, provider_reference=reference
            )

        spec = ToolSpec("checkout", "v1", frozenset({"refund"}), Arguments, resource)
        policy = load_policy("""schema_version: 1
policy_id: refunds
default: DENY
rules:
  - id: review-refund
    effect: REQUIRE_APPROVAL
    match:
      agents: [agent, api-agent, worker-agent]
      scopes: [customer-a]
      tools: [checkout]
      actions: [refund]
      resource_kinds: [customer]
      resources: [customer-a]
""")
        self.agent = AgentIdentity(agent_id=agent_id, scope="customer-a")
        self.executor = GuardedExecutor(
            policy,
            journal=journal,
            audience="checkout",
            identity_verifier=Verifier(checkout.agent, self.agent),
            approval_authority=self.authority,
            registry=ExecutableToolRegistry([ToolBinding(spec, refund, require_receipt=True)]),
        )

    def request(self, req):
        return dict(
            request_id=req.operation_id,
            audience="checkout",
            agent=self.agent.model_dump(),
            tool="checkout",
            tool_revision="v1",
            action="refund",
            resource={"kind": "customer", "identifier": ORDERS[req.order]},
            arguments=req.body(),
        )

    def pending(self, req, identity):
        return self.executor.execute(self.request(req), authentication=identity).approval_reference

    def approve(self, ref, reviewed, identity):
        review = self.authority.review(ref, authentication=identity)
        if (
            not isinstance(review, ApprovalReview)
            or review.request.arguments.to_dict() != reviewed.body()
        ):
            return False
        return (
            self.authority.approve(
                ref, expected_binding=review.binding, authentication=identity
            ).state.value
            == "APPROVED"
        )

    def execute(self, ref, req, identity):
        result = self.executor.execute(
            self.request(req), authentication=identity, approval_reference=ref
        )
        return {
            ReceiptCode.ALREADY_CONFIRMED: "ALREADY_POSTED",
            ReceiptCode.CONFLICT: "OPERATION_CONFLICT",
            ReceiptCode.LIMIT_REACHED: "REFUND_LIMIT",
        }.get(result.receipt_code, result.status.value)
