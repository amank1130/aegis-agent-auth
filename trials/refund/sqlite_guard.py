"""Application-specific comparison guard using only Python and SQLite."""

import hashlib
import json
import secrets
import time
from contextlib import closing

from checkout import ORDERS, MissingReceipt, connect


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


class Guard:
    def __init__(self, directory, checkout, agent_id="agent"):
        self.agent_id = agent_id
        self.checkout = checkout
        self.path = directory / "guard.sqlite3"
        with closing(connect(self.path)) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS grants(ref TEXT PRIMARY KEY, "
                "binding TEXT, state TEXT, expiry REAL)"
            )
            db.execute("CREATE TABLE IF NOT EXISTS events(kind TEXT, ref TEXT)")

    def binding(self, req):
        return digest(
            json.dumps(["checkout", self.agent_id, "customer-a", "refund", "v1", req.body()])
        )

    def pending(self, req, identity):
        if identity is not self.checkout.agent or ORDERS[req.order] != "customer-a":
            return None
        ref = secrets.token_urlsafe(32)
        with closing(connect(self.path)) as db, db:
            db.execute(
                "INSERT INTO grants VALUES(?,?,'pending',?)",
                (digest(ref), self.binding(req), time.time() + 300),
            )
            db.execute("INSERT INTO events VALUES('pending',?)", (digest(ref),))
        return ref

    def approve(self, ref, reviewed, identity):
        if identity is not self.checkout.reviewer:
            return False
        with closing(connect(self.path)) as db, db:
            ok = db.execute(
                "UPDATE grants SET state='approved' WHERE ref=? AND binding=? "
                "AND state='pending' AND expiry>?",
                (digest(ref), self.binding(reviewed), time.time()),
            ).rowcount
            if ok:
                db.execute("INSERT INTO events VALUES('approved',?)", (digest(ref),))
        return bool(ok)

    def execute(self, ref, req, identity):
        if identity is not self.checkout.agent or ORDERS[req.order] != "customer-a":
            return "BLOCKED"
        with closing(connect(self.path)) as db, db:
            ok = db.execute(
                "UPDATE grants SET state='spent' WHERE ref=? AND binding=? "
                "AND state='approved' AND expiry>?",
                (digest(ref), self.binding(req), time.time()),
            ).rowcount
            if not ok:
                return "BLOCKED"
            db.execute("INSERT INTO events VALUES('admission',?)", (digest(ref),))
        try:
            result = self.checkout.refund(req) or "SUCCEEDED"
        except MissingReceipt:
            result = "OUTCOME_UNCERTAIN"
        with closing(connect(self.path)) as db, db:
            db.execute("INSERT INTO events VALUES(?,?)", (result, digest(ref)))
        return result
