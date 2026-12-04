"""Private pipe endpoints for the local export fixture. All records are synthetic."""

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import subprocess
import sys
from contextlib import closing


def receive(database: str, lose_ack: bool) -> None:
    # The trusted launcher provisions the receiver with a verifier, never a bearer key.
    verifier = os.environ.pop("AEGIS_PILOT_VERIFIER")
    envelope = json.load(sys.stdin.buffer)
    digest = hashlib.sha256(envelope["credential"].encode("ascii")).hexdigest()
    if not hmac.compare_digest(verifier, digest):
        raise ValueError("Unauthorized delivery")
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS deliveries (body TEXT NOT NULL)")
        db.execute("INSERT INTO deliveries VALUES (?)", (json.dumps(envelope["delivery"]),))
    if not lose_ack:
        print("accepted")


def deliver(database: str, mode: str) -> None:
    args = json.load(sys.stdin.buffer)
    delivery = {key: args[key] for key in ("ticket", "tenant", "recipient", "content")}
    credential = secrets.token_hex(32)
    env = {**os.environ, "AEGIS_PILOT_VERIFIER": hashlib.sha256(credential.encode()).hexdigest()}
    receipt = subprocess.run(
        [sys.executable, "-I", __file__, "receive", database, mode],
        input=json.dumps({"credential": credential, "delivery": delivery}).encode(),
        capture_output=True,
        timeout=8,
        env=env,
        check=True,
    )
    if receipt.stdout.strip() == b"accepted":
        print("accepted")


if __name__ == "__main__":
    role, database, mode = sys.argv[1:]
    if role == "receive":
        receive(database, mode == "lose-ack")
    elif role == "deliver":
        deliver(database, mode)
