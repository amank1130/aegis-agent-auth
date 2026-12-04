"""Shared synthetic checkout, authenticated sessions and append-only receiver."""

import sqlite3
from contextlib import closing
from dataclasses import asdict, dataclass

ORDERS = {"order-a": "customer-a", "order-b": "customer-b"}


def connect(path):
    db = sqlite3.connect(path, timeout=1)
    if db.execute("PRAGMA journal_mode=DELETE").fetchone() != ("delete",):
        db.close()
        raise RuntimeError("Rollback journal required")
    db.execute("PRAGMA synchronous=FULL")
    return db


@dataclass(frozen=True)
class Refund:
    order: str
    cents: int
    operation_id: str = "checkout-trial"

    def body(self):
        return asdict(self)


def parse(body):
    if type(body) is not dict or set(body) not in (
        {"order", "cents"},
        {"order", "cents", "operation_id"},
    ):
        raise ValueError
    if type(body["order"]) is not str or body["order"] not in ORDERS:
        raise ValueError
    if type(body["cents"]) is not int or not 0 < body["cents"] <= 10000:
        raise ValueError
    key = body.get("operation_id", "checkout-trial")
    if (
        type(key) is not str
        or not 1 <= len(key) <= 64
        or not key.isascii()
        or not key.replace("-", "").isalnum()
    ):
        raise ValueError
    return Refund(**body)


class MissingReceipt(Exception):
    pass


class Checkout:
    def __init__(self, directory, lose_ack):
        self.agent, self.reviewer = object(), object()
        self.path = directory / "ledger.sqlite3"
        self.lose_ack = lose_ack
        with closing(connect(self.path)) as db, db:
            db.execute(
                "CREATE TABLE refunds(customer TEXT, order_id TEXT, "
                "usd_cents INTEGER, operation_id TEXT)"
            )

    def refund(self, request):
        with closing(connect(self.path)) as db, db:
            db.execute(
                "INSERT INTO refunds VALUES(?,?,?,?)",
                (ORDERS[request.order], request.order, request.cents, request.operation_id),
            )
        if self.lose_ack:
            raise MissingReceipt

    def rows(self):
        with closing(connect(self.path)) as db:
            return db.execute(
                "SELECT customer, order_id, usd_cents FROM refunds ORDER BY rowid"
            ).fetchall()

    def lookup(self, request):
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True)) as db:
            rows = db.execute(
                "SELECT rowid FROM refunds WHERE operation_id=? AND order_id=? AND usd_cents=?",
                (request.operation_id, request.order, request.cents),
            ).fetchall()
        return f"posting-{rows[0][0]}" if len(rows) == 1 else None
