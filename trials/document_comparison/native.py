"""Single-purpose application approval with durable SQLite admission."""

import json
import secrets
import sqlite3
import time
from contextlib import closing
from hashlib import sha256
from types import SimpleNamespace


def digest(value):
    return sha256(value.encode()).hexdigest()


class Native:
    def __init__(self, root, connector):
        self.connector = connector
        self.agent, self.reviewer = object(), object()
        self.path = root / "native.sqlite3"
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "CREATE TABLE grants(ref TEXT PRIMARY KEY, binding TEXT, state TEXT, expires REAL)"
            )
            db.execute("CREATE TABLE audit(event TEXT, ref TEXT)")

    def pending(self, req):
        ref = secrets.token_urlsafe(32)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "INSERT INTO grants VALUES(?,?,'pending',?)",
                (digest(ref), digest(json.dumps(req, sort_keys=True)), time.time() + 300),
            )
        return ref

    def approve(self, req, ref, reviewer):
        if reviewer is not self.reviewer:
            return False
        return self.transition(req, ref, "pending", "approved")

    def transition(self, req, ref, previous, new):
        with closing(sqlite3.connect(self.path)) as db, db:
            count = db.execute(
                "UPDATE grants SET state=? WHERE ref=? AND binding=? AND state=? AND expires>?",
                (new, digest(ref), digest(json.dumps(req, sort_keys=True)), previous, time.time()),
            ).rowcount
            if count:
                db.execute("INSERT INTO audit VALUES(?,?)", (new, digest(ref)))
        return bool(count)

    def resolve(self, req):
        args = req["arguments"]
        if (
            req["tool"] == "export"
            and req["action"] == "send"
            and req["resource"] == {"kind": "document", "identifier": "design"}
            and args.get("document") == "design"
            and args.get("destination") in ("archive", "review-room")
        ):
            return self.connector
        return None

    def execute(self, req, ref, agent):
        connector = self.resolve(req)
        if (
            agent is not self.agent
            or req["agent"] != {"agent_id": "analyst", "scope": "lab"}
            or req["audience"] != "vault"
            or req["tool_revision"] != "v1"
            or connector is None
            or not self.transition(req, ref, "approved", "admitted")
        ):
            return "BLOCKED"
        try:
            receipt = connector(
                SimpleNamespace(request_id=req["request_id"], arguments=req["arguments"])
            )
            if receipt.operation_id != req["request_id"]:
                status = "OUTCOME_UNCERTAIN"
            else:
                status = {"CONFIRMED": "SUCCEEDED", "VERSION_UNAVAILABLE": "REJECTED"}[
                    receipt.code.value
                ]
        except Exception:
            status = "OUTCOME_UNCERTAIN"
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO audit VALUES(?,?)", (status, digest(ref)))
        return status
