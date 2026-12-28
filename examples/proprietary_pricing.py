"""Local, synthetic quote service. The agent-facing boundary is QuoteService.call."""

import json
import sqlite3
from contextlib import closing
from typing import Annotated, Literal

from pydantic import Field

from aegis import (
    AgentIdentity,
    ExecutableToolRegistry,
    ExecutionReason,
    ExecutionStatus,
    GuardedExecutor,
    Resource,
    SQLiteAuditJournal,
    ToolArguments,
    ToolBinding,
    ToolSpec,
    load_policy,
)
from examples.export_pilot import Session


class QuoteArguments(ToolArguments):
    product: Literal["standard", "premium"]
    units: Annotated[int, Field(ge=1, le=50)]


class OrderQuoteArguments(QuoteArguments):
    order_id: str | None = None


def account_resource(*, action, arguments, identity):
    return Resource(kind="account", identifier=identity.agent_id)


class QuoteService:
    def __init__(
        self,
        directory,
        *,
        budget=5,
        verified_orders=None,
        account="buyer",
        customer=None,
        customer_budget=None,
    ):
        if (customer is None) != (customer_budget is None):
            raise ValueError("Specify both customer and customer_budget")
        if customer is not None and (
            not isinstance(customer, str)
            or not customer.strip()
            or type(customer_budget) is not int
            or customer_budget < 0
        ):
            raise ValueError("Invalid customer budget")
        self.session = Session(AgentIdentity(agent_id=account, scope="quotes"))
        self.database = directory / "usage.sqlite3"
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS usage(account TEXT PRIMARY KEY, "
                "remaining INTEGER NOT NULL)"
            )
            db.execute(
                "INSERT OR IGNORE INTO usage VALUES (?,?)", (self.session.identity.agent_id, budget)
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS customers(customer TEXT PRIMARY KEY, "
                "remaining INTEGER NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS memberships(account TEXT PRIMARY KEY, "
                "customer TEXT NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS quote_receipts(account TEXT NOT NULL, "
                "operation TEXT NOT NULL, customer TEXT, order_id TEXT, product TEXT NOT NULL, "
                "units INTEGER NOT NULL, total_cents INTEGER, PRIMARY KEY(account, operation))"
            )
            if customer is not None:
                db.execute(
                    "INSERT OR IGNORE INTO customers VALUES (?,?)", (customer, customer_budget)
                )
                db.execute("INSERT OR IGNORE INTO memberships VALUES (?,?)", (account, customer))
                if db.execute(
                    "SELECT customer FROM memberships WHERE account=?", (account,)
                ).fetchone() != (customer,):
                    raise ValueError("Conflicting customer assignment")

        # The host provisions order records separately from the agent-facing API.
        orders = None if verified_orders is None else dict(verified_orders)

        def guarded_quote(context):
            if orders is not None:
                product = context.arguments["product"]
                units = context.arguments["units"]
                order_id = context.arguments["order_id"]
                if order_id is None:
                    # Published catalog estimates do not consult the private engine.
                    rate = {"standard": 300, "premium": 550}[product]
                    return {"currency": "USD", "estimate_cents": 500 + rate * units}
                if orders.get(order_id) != (context.agent.agent_id, product, units):
                    return {"status": "order_unverified"}

            key = (context.agent.agent_id, context.request_id)
            product, units = context.arguments["product"], context.arguments["units"]
            with closing(sqlite3.connect(self.database)) as db, db:
                db.execute("BEGIN IMMEDIATE")
                membership = db.execute(
                    "SELECT customer FROM memberships WHERE account=?", (key[0],)
                ).fetchone()
                binding = (
                    membership[0] if membership else None,
                    context.arguments.get("order_id"),
                    product,
                    units,
                )
                receipt = db.execute(
                    "SELECT customer, order_id, product, units, total_cents FROM quote_receipts "
                    "WHERE account=? AND operation=?",
                    key,
                ).fetchone()
                if receipt is not None:
                    if receipt[:4] != binding:
                        return {"status": "operation_mismatch"}
                    if receipt[4] is None:
                        return {"status": "operation_unresolved"}
                    return {"currency": "USD", "total_cents": receipt[4]}
                admitted = db.execute(
                    "UPDATE usage SET remaining=remaining-1 WHERE account=? AND remaining>0",
                    (context.agent.agent_id,),
                ).rowcount
                if admitted != 1:
                    return {"status": "budget_exhausted"}
                if (
                    membership is not None
                    and db.execute(
                        "UPDATE customers SET remaining=remaining-1 "
                        "WHERE customer=? AND remaining>0",
                        membership,
                    ).rowcount
                    != 1
                ):
                    db.rollback()
                    return {"status": "budget_exhausted"}
                db.execute(
                    "INSERT INTO quote_receipts(account, operation, customer, order_id, "
                    "product, units) VALUES (?,?,?,?,?,?)",
                    (*key, *binding),
                )
            # Only the creator may compute. An interrupted reservation remains unresolved.
            try:
                total = self._price(product, units)
                with closing(sqlite3.connect(self.database)) as db, db:
                    updated = db.execute(
                        "UPDATE quote_receipts SET total_cents=? WHERE account=? AND operation=? "
                        "AND total_cents IS NULL",
                        (total, *key),
                    ).rowcount
                    if updated != 1:
                        return {"status": "operation_unresolved"}
            except Exception:
                return {"status": "operation_unresolved"}
            return {"currency": "USD", "total_cents": total}

        spec = ToolSpec(
            "pricing",
            "v1",
            frozenset({"quote"}),
            QuoteArguments if orders is None else OrderQuoteArguments,
            account_resource,
        )
        self.executor = GuardedExecutor(
            load_policy(f"""schema_version: 1
policy_id: quote-service
default: DENY
rules:
  - id: customer-quote
    effect: ALLOW
    match:
      agents: [{json.dumps(account)}]
      scopes: [quotes]
      tools: [pricing]
      actions: [quote]
      resource_kinds: [account]
      resources: [{json.dumps(account)}]
"""),
            registry=ExecutableToolRegistry([ToolBinding(spec, guarded_quote)]),
            identity_verifier=self.session,
            audience="pricing-host",
            journal=SQLiteAuditJournal(directory / "audit.sqlite3", serialize_appends=True),
        )

    def _price(self, product, units):
        private_costs = {"standard": 217, "premium": 463}
        return 450 + units * (private_costs[product] + 95)

    def call(self, operation, arguments, authentication, *, action="quote"):
        result = self.executor.execute(
            dict(
                request_id=operation,
                audience="pricing-host",
                agent=self.session.identity.model_dump(),
                tool="pricing",
                tool_revision="v1",
                action=action,
                resource=dict(kind="account", identifier=self.session.identity.agent_id),
                arguments=arguments,
            ),
            authentication=authentication,
        )
        if result.status is ExecutionStatus.OUTCOME_UNCERTAIN:
            return {"status": "outcome_uncertain"}
        if (
            result.status is ExecutionStatus.BLOCKED
            and result.reason is ExecutionReason.AUDIT_UNAVAILABLE
        ):
            return {"status": "audit_unavailable"}
        if result.status is not ExecutionStatus.SUCCEEDED:
            return {"status": "unavailable"}
        return result.output
