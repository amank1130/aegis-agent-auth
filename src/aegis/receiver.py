"""Local authenticated delivery. Only the trusted admitted handler may hold the issuer."""

import hmac
import re
import secrets
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from aegis.approval.binding import canonical
from aegis.models import AuthorizationContext

_LIFETIME = 30


def _mac(key: bytes, audience: str, digest: str, stamp: str, body: bytes) -> str:
    prefix = canonical(["aegis.delivery.v1", audience, digest, stamp])
    return hmac.digest(key, prefix + b"\0" + body, "sha256").hex()


def _validate(key: bytes, audience: str, digest: str) -> None:
    if type(key) is not bytes or len(key) < 32 or type(audience) is not str or not audience:
        raise ValueError("Invalid receiver configuration")
    if type(digest) is not str or not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("Invalid policy digest")


def _snapshot(request: AuthorizationContext, audience: str) -> bytes:
    if type(request) is not AuthorizationContext or request.audience != audience:
        raise ValueError("Invalid request")
    return canonical(request.model_dump(mode="json"))


class DeliveryIssuer:
    """Host-only capability. Issue once after committed admission, never on a worker retry."""

    def __init__(self, key: bytes, audience: str, policy_digest: str):
        _validate(key, audience, policy_digest)
        self._key = key
        self._audience = audience
        self._digest = policy_digest

    def issue(self, request: AuthorizationContext) -> str:
        body = _snapshot(request, self._audience)
        stamp = f"{int(time.time()):010d}.{secrets.token_hex(32)}"
        return stamp + "." + _mac(self._key, self._audience, self._digest, stamp, body)


class VerifiedInbox:
    """The committed SQLite row is the entire effect. Share one durable database per receiver."""

    def __init__(self, database: Path, key: bytes, audience: str, policy_digest: str):
        _validate(key, audience, policy_digest)
        self._key = key
        self._audience = audience
        self._digest = policy_digest
        self._database = database
        with closing(sqlite3.connect(database)) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS verified_deliveries "
                "(nonce TEXT PRIMARY KEY, body BLOB NOT NULL)"
            )

    def accept(self, request: AuthorizationContext, proof: object) -> bool:
        """False means rejected. Storage errors propagate, including uncertain commits."""
        if type(proof) is not str or not re.fullmatch(
            r"[0-9]{10}\.[0-9a-f]{64}\.[0-9a-f]{64}", proof
        ):
            return False
        try:
            body = _snapshot(request, self._audience)
        except (TypeError, ValueError):
            return False
        stamp, tag = proof.rsplit(".", 1)
        expected = _mac(self._key, self._audience, self._digest, stamp, body)
        if not hmac.compare_digest(tag, expected):
            return False
        issued, nonce = stamp.split(".")
        with (
            closing(
                sqlite3.connect(self._database.resolve().as_uri() + "?mode=rw", uri=True)
            ) as db,
            db,
        ):
            db.execute("BEGIN IMMEDIATE")
            if not 0 <= int(time.time()) - int(issued) < _LIFETIME:
                return False
            cursor = db.execute(
                "INSERT INTO verified_deliveries VALUES (?, ?) ON CONFLICT(nonce) DO NOTHING",
                (nonce, body),
            )
            return cursor.rowcount == 1
