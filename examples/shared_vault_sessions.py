"""Trusted, single-machine SQLite session gate for the multi-worker vault trial."""

import hashlib
import secrets
import sqlite3
from contextlib import closing


class SharedSessions:
    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS sessions(key TEXT PRIMARY KEY, active INTEGER)")
            db.execute("CREATE TABLE IF NOT EXISTS ordering(event TEXT NOT NULL)")

    def issue(self):
        token = secrets.token_hex(32)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO sessions VALUES (?,1)", (self.key(token),))
        return token

    @staticmethod
    def key(token):
        return hashlib.sha256(token.encode("ascii")).hexdigest()

    def revoke(self, token):
        with closing(sqlite3.connect(self.path, timeout=15)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute("UPDATE sessions SET active=0 WHERE key=?", (self.key(token),))
            if changed.rowcount != 1:
                raise ValueError("UNKNOWN_SESSION")
            db.execute("INSERT INTO ordering VALUES ('revoked')")

    def execute(self, vault, token, request, reference):
        # Separate database from the SDK journal. No stale allow cache.
        with closing(sqlite3.connect(self.path, timeout=15)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT active FROM sessions WHERE key=?", (self.key(token),)
            ).fetchone()
            evidence = vault.agent.evidence if row == (1,) else None
            result = vault.executor.execute(
                request, authentication=evidence, approval_reference=reference
            )
            db.execute("INSERT INTO ordering VALUES (?)", (result.status.value,))
            return result
