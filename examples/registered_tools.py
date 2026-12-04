"""Trusted startup registration for the vault's additional tools."""

from typing import Annotated, Literal

from pydantic import Field

from aegis import Resource, ToolArguments, ToolBinding, ToolSpec


class RefundArguments(ToolArguments):
    order: Literal["order-a", "order-b"]
    cents: Annotated[int, Field(gt=0, le=10000)]


def refund_resource(*, arguments, action, identity):
    owners = {"order-a": "customer-a", "order-b": "customer-b"}
    return Resource(kind="customer", identifier=owners[arguments["order"]])


def registered_tools(refund_connector):
    """Register trusted callables here. Authorization comes from the host policy."""
    return (
        ToolBinding(
            ToolSpec("refund", "v1", frozenset({"post"}), RefundArguments, refund_resource),
            refund_connector,
            require_receipt=True,
        ),
    )
