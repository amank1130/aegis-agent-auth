"""Independent SQLite witness for the signed inbox. Both files are host-controlled."""

import hashlib
import secrets
import sqlite3
from contextlib import closing
from pathlib import Path


class CheckpointError(RuntimeError):
    """The inbox and the trusted checkpoint cannot be reconciled automatically."""


def _digest(db: sqlite3.Connection) -> bytes:
    h = hashlib.sha256(b"aegis-inbox-v1")
    for query in (
        "SELECT identity FROM inbox_enrollment",
        "SELECT key FROM revoked_issuers ORDER BY key",
        "SELECT receiver,op,body,digest,key,ref,sig FROM signed_deliveries ORDER BY receiver,op",
    ):
        h.update(b"T")
        for row in db.execute(query):
            h.update(b"R")
            for value in row:
                if isinstance(value, str):
                    h.update(b"S")
                    data = value.encode()
                elif isinstance(value, bytes):
                    h.update(b"B")
                    data = value
                else:
                    raise CheckpointError("Invalid inbox record")
                h.update(len(data).to_bytes(8, "big"))
                h.update(data)
    return h.digest()


def enroll(db: sqlite3.Connection, path: Path) -> None:
    db.execute("CREATE TABLE inbox_enrollment (identity BLOB NOT NULL)")
    db.execute("INSERT INTO inbox_enrollment VALUES (?)", (secrets.token_bytes(32),))
    digest = _digest(db)
    # Never create a replacement witness during normal startup or recovery.
    with path.open("xb"):
        pass
    with closing(_connect(path)) as witness, witness:
        witness.execute("CREATE TABLE checkpoint (id INTEGER PRIMARY KEY, digest BLOB NOT NULL)")
        witness.execute("INSERT INTO checkpoint VALUES (1, ?)", (digest,))


def _connect(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)


def verify(db: sqlite3.Connection, path: Path | None) -> bytes | None:
    enrolled = db.execute("SELECT 1 FROM sqlite_master WHERE name='inbox_enrollment'").fetchone()
    if path is None and not enrolled:
        return None
    if path is None or not enrolled:
        raise CheckpointError("Inbox checkpoint configuration mismatch")
    digest = _digest(db)
    with closing(_connect(path)) as witness:
        if witness.execute("SELECT id,digest FROM checkpoint").fetchall() != [(1, digest)]:
            raise CheckpointError("Inbox checkpoint mismatch")
    return digest


def advance(db: sqlite3.Connection, path: Path | None, previous: bytes | None) -> None:
    if path is None and previous is None:
        return
    if path is None or previous is None:
        raise CheckpointError("Missing checkpoint")
    # Commit first. A crash before the inbox commits must block further operations.
    with closing(_connect(path)) as witness, witness:
        witness.execute("PRAGMA synchronous=FULL")
        changed = witness.execute(
            "UPDATE checkpoint SET digest=? WHERE id=1 AND digest=?", (_digest(db), previous)
        )
        if changed.rowcount != 1:
            raise CheckpointError("Checkpoint changed during delivery")
