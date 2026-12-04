"""Synthetic persistent vault connector and independent local receiver for the version trial."""

import json
import sqlite3
import subprocess
import sys
from contextlib import closing
from hashlib import sha256
from pathlib import Path


class VersionedExport:
    def __init__(self, directory, *, lose_ack=False):
        self.directory = directory
        self.database = directory / "receiver.sqlite3"
        self.lose_ack = lose_ack

    def publish(self, document, body, *, retain_previous=True):
        # These storage operations are trusted fixture administration.
        directory = self.directory / document
        directory.mkdir(exist_ok=True)
        current = directory / "current"
        previous = current.read_text() if current.exists() else None
        version = sha256(body).hexdigest()
        (directory / version).write_bytes(body)
        current.write_text(version)
        if previous and previous != version and not retain_previous:
            (directory / previous).unlink()
        return version

    def __call__(self, request):
        from aegis import ConnectorReceipt, ReceiptCode

        args = request.arguments
        version = args["version"]
        body = None
        if len(version) == 64 and all(c in "0123456789abcdef" for c in version):
            try:
                body = (self.directory / args["document"] / version).read_bytes()
            except FileNotFoundError:
                pass
        if body is None or sha256(body).hexdigest() != version:
            return ConnectorReceipt(
                operation_id=request.request_id, code=ReceiptCode.VERSION_UNAVAILABLE
            )
        packet = dict(
            operation=request.request_id, destination=args["destination"], body=body.hex()
        )
        response = subprocess.run(
            [sys.executable, "-I", __file__, "deliver", str(self.database)],
            input=json.dumps(packet),
            text=True,
            capture_output=True,
            check=True,
            timeout=15,
        )
        if self.lose_ack:
            raise OSError("ACK_LOST")
        return ConnectorReceipt(
            operation_id=response.stdout,
            code=ReceiptCode.CONFIRMED,
            provider_reference=request.request_id,
        )


def receiver(mode, database):
    if mode == "lookup":
        operation = sys.stdin.read()
        with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            rows = db.execute(
                "SELECT destination,hex(body) FROM deliveries WHERE operation=?", (operation,)
            ).fetchall()
        print(json.dumps(rows))
        return
    if mode != "deliver":
        raise ValueError("UNKNOWN_MODE")
    packet = json.load(sys.stdin)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS deliveries("
            "operation TEXT PRIMARY KEY, destination TEXT, body BLOB)"
        )
        db.execute(
            "INSERT INTO deliveries VALUES(?,?,?)",
            (packet["operation"], packet["destination"], bytes.fromhex(packet["body"])),
        )
    print(packet["operation"], end="")


if __name__ == "__main__":
    receiver(sys.argv[1], Path(sys.argv[2]))
