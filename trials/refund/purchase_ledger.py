"""Atomic synthetic payment ledger. Amounts are USD cents, scoped to the purchase."""

import sqlite3
from contextlib import closing

from checkout import ORDERS, MissingReceipt, connect


class PurchaseLedger:
    def __init__(self, directory, lose_ack):
        self.path = directory / "purchases.sqlite3"
        self.agent, self.reviewer = object(), object()
        self.lose_ack = lose_ack
        with closing(connect(self.path)) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS purchases (order_id TEXT PRIMARY KEY, "
                "remaining INTEGER NOT NULL CHECK(remaining >= 0))"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS postings (operation_id TEXT PRIMARY KEY, "
                "order_id TEXT NOT NULL, cents INTEGER NOT NULL CHECK(cents>0))"
            )
            db.executemany(
                "INSERT OR IGNORE INTO purchases VALUES(?,10000)", ((order,) for order in ORDERS)
            )

    def refund(self, req):
        with closing(connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute(
                "SELECT order_id,cents FROM postings WHERE operation_id=?", (req.operation_id,)
            ).fetchone()
            if prior is not None:
                return "ALREADY_POSTED" if prior == (req.order, req.cents) else "OPERATION_CONFLICT"
            if type(req.cents) is not int or req.cents <= 0:
                return "INVALID_AMOUNT"
            debit = db.execute(
                "UPDATE purchases SET remaining=remaining-? WHERE order_id=? AND remaining>=?",
                (req.cents, req.order, req.cents),
            )
            if debit.rowcount != 1:
                return "REFUND_LIMIT"
            db.execute(
                "INSERT INTO postings VALUES(?,?,?)", (req.operation_id, req.order, req.cents)
            )
        if self.lose_ack:
            raise MissingReceipt
        return "POSTED"

    def snapshot(self):
        with closing(connect(self.path)) as db:
            db.execute("BEGIN")
            return dict(
                balances=dict(db.execute("SELECT order_id, remaining FROM purchases")),
                postings=db.execute(
                    "SELECT operation_id,order_id,cents FROM postings ORDER BY operation_id"
                ).fetchall(),
            )

    def lookup(self, request):
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True)) as db:
            rows = db.execute(
                "SELECT rowid FROM postings WHERE operation_id=? AND order_id=? AND cents=?",
                (request.operation_id, request.order, request.cents),
            ).fetchall()
        return f"posting-{rows[0][0]}" if len(rows) == 1 else None
