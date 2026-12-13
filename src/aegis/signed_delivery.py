"""Receiver-bound Ed25519 authorization and durable SQLite delivery receipts."""

import hashlib
import re
import secrets
import sqlite3
import time
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path

from aegis.approval.binding import canonical
from aegis.models import AuthorizationContext
from aegis.receipts import ConnectorReceipt, ReceiptCode

type Sign = Callable[[bytes], bytes]
type Verify = Callable[[bytes, bytes, bytes], bool]


def _key(key: bytes) -> bytes:
    if type(key) is not bytes or len(key) != 32:
        raise ValueError("Expected raw Ed25519 public key")
    return key


def _signature(value: bytes) -> bytes:
    if type(value) is not bytes or len(value) != 64:
        raise ValueError("Invalid Ed25519 signature")
    return value


@dataclass(frozen=True, slots=True)
class Target:
    receiver: str
    audience: str
    policy_digest: str

    def __post_init__(self) -> None:
        for name in (self.receiver, self.audience):
            if type(name) is not str or not re.fullmatch(
                r"[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,127}", name
            ):
                raise ValueError("Invalid target")
        if type(self.policy_digest) is not str or not re.fullmatch(
            "[a-f0-9]{64}", self.policy_digest
        ):
            raise ValueError("Invalid policy digest")

    def snapshot(self, request: AuthorizationContext) -> tuple[str, bytes, str]:
        if type(request) is not AuthorizationContext or request.audience != self.audience:
            raise ValueError("Invalid request")
        validated = AuthorizationContext.model_validate(request)
        body = canonical(validated.model_dump(mode="json"))
        digest = hashlib.sha256(
            canonical([self.receiver, self.policy_digest, body.hex()])
        ).hexdigest()
        return validated.request_id, body, digest


@dataclass(frozen=True, slots=True, repr=False)
class Permit:
    public_key: bytes
    issued: int
    nonce: bytes
    signature: bytes

    def message(self, digest: str) -> bytes:
        if type(self.issued) is not int or type(self.nonce) is not bytes or len(self.nonce) != 32:
            raise ValueError("Invalid permit")
        return canonical(
            ["aegis.permit.v1", _key(self.public_key).hex(), digest, self.issued, self.nonce.hex()]
        )


class PermitIssuer:
    """Trusted host capability. Call only inside an admitted tool handler."""

    def __init__(self, target: Target, public_key: bytes, sign: Sign):
        self.target = target
        self.public_key = _key(public_key)
        self._sign = sign

    def issue(self, request: AuthorizationContext) -> Permit:
        digest = self.target.snapshot(request)[2]
        unsigned = Permit(self.public_key, int(time.time()), secrets.token_bytes(32), b"")
        return Permit(
            self.public_key,
            unsigned.issued,
            unsigned.nonce,
            _signature(self._sign(unsigned.message(digest))),
        )


@dataclass(frozen=True, slots=True, repr=False)
class SignedReceipt:
    public_key: bytes
    reference: str
    signature: bytes = field(repr=False)

    def message(self, digest: str) -> bytes:
        if type(self.reference) is not str or not re.fullmatch("[0-9a-f]{64}", self.reference):
            raise ValueError("Invalid receipt")
        return canonical(
            ["aegis.committed.v1", _key(self.public_key).hex(), digest, self.reference]
        )

    def verifies(
        self,
        target: Target,
        request: AuthorizationContext,
        trusted: frozenset[bytes],
        verify: Verify,
    ) -> bool:
        try:
            return (
                _key(self.public_key) in trusted
                and verify(
                    self.public_key,
                    self.message(target.snapshot(request)[2]),
                    _signature(self.signature),
                )
                is True
            )
        except Exception:
            return False


@dataclass(frozen=True, slots=True)
class Delivery:
    code: ReceiptCode
    receipt: SignedReceipt | None = None


class SignedInbox:
    """One receiver, one host-controlled database, one effect per stable operation ID."""

    def __init__(
        self,
        path: Path,
        target: Target,
        issuers: frozenset[bytes],
        receipt_key: bytes,
        sign: Sign,
        verify: Verify,
        previous_receipt_keys: frozenset[bytes] = frozenset(),
    ):
        self.target = target
        self._path = path.resolve()
        self._issuers = frozenset(_key(k) for k in issuers)
        self._receipt_key = _key(receipt_key)
        self._trusted = frozenset(_key(k) for k in previous_receipt_keys) | {receipt_key}
        if self._trusted & self._issuers:
            raise ValueError("Separate authorization and receipt keys required")
        self._sign = sign
        self._verify = verify
        with closing(sqlite3.connect(self._path)) as db:
            db.execute("CREATE TABLE IF NOT EXISTS revoked_issuers (key BLOB PRIMARY KEY)")
            db.execute(
                "CREATE TABLE IF NOT EXISTS signed_deliveries (receiver TEXT, op TEXT, "
                "body BLOB, digest TEXT, key BLOB, ref TEXT, sig BLOB, PRIMARY KEY(receiver,op))"
            )

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path.as_uri() + "?mode=rw", uri=True)

    def revoke(self, key: bytes) -> None:
        """Administrative only. Persistently revoke the key for all workers sharing this DB."""
        with closing(self._connect()) as db, db:
            db.execute("INSERT OR IGNORE INTO revoked_issuers VALUES (?)", (_key(key),))

    def _lookup(self, db: sqlite3.Connection, op: str, body: bytes, digest: str) -> Delivery | None:
        row = db.execute(
            "SELECT body,digest,key,ref,sig FROM signed_deliveries WHERE receiver=? AND op=?",
            (self.target.receiver, op),
        ).fetchone()
        if row is None:
            return None
        if row[:2] != (body, digest):
            return Delivery(ReceiptCode.CONFLICT)
        receipt = SignedReceipt(*row[2:])
        if not self._valid(receipt, digest):
            raise ValueError("Unverifiable stored receipt")
        return Delivery(ReceiptCode.ALREADY_CONFIRMED, receipt)

    def _valid(self, receipt: SignedReceipt, digest: str) -> bool:
        return (
            _key(receipt.public_key) in self._trusted
            and self._verify(
                receipt.public_key, receipt.message(digest), _signature(receipt.signature)
            )
            is True
        )

    def recover(self, request: AuthorizationContext) -> Delivery | None:
        """Authenticated host only. Read without re-executing or requiring a live permit."""
        with closing(self._connect()) as db:
            return self._lookup(db, *self.target.snapshot(request))

    def accept(self, request: AuthorizationContext, permit: object) -> Delivery:
        refused = Delivery(ReceiptCode.REFUSED)
        if type(permit) is not Permit:
            return refused
        try:
            op, body, digest = self.target.snapshot(request)
            key = _key(permit.public_key)
            if (
                key not in self._issuers
                or self._verify(key, permit.message(digest), _signature(permit.signature))
                is not True
            ):
                return refused
        except Exception:
            return refused
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM revoked_issuers WHERE key=?", (key,)).fetchone():
                return refused
            if not 0 <= int(time.time()) - permit.issued < 30:
                return refused
            prior = self._lookup(db, op, body, digest)
            if prior is not None:
                return prior
            ref = secrets.token_hex(32)
            msg = SignedReceipt(self._receipt_key, ref, b"").message(digest)
            receipt = SignedReceipt(self._receipt_key, ref, _signature(self._sign(msg)))
            if not self._valid(receipt, digest):
                raise ValueError("Invalid receiver signing configuration")
            db.execute(
                "INSERT INTO signed_deliveries VALUES (?,?,?,?,?,?,?)",
                (self.target.receiver, op, body, digest, self._receipt_key, ref, receipt.signature),
            )
        return Delivery(ReceiptCode.CONFIRMED, receipt)


class SignedConnector:
    """Register with ToolBinding(require_receipt=True). Pin receiver keys on the host."""

    def __init__(
        self,
        issuer: PermitIssuer,
        send: Callable[[AuthorizationContext, Permit], Delivery],
        trusted: frozenset[bytes],
        verify: Verify,
    ):
        self._issuer = issuer
        self._send = send
        self._trusted = frozenset(_key(k) for k in trusted)
        if not self._trusted or issuer.public_key in self._trusted:
            raise ValueError("Invalid receipt trust configuration")
        self._verify = verify

    def __call__(self, request: AuthorizationContext) -> ConnectorReceipt:
        from aegis.errors import ToolOutcomeUnknown

        try:
            result = self._send(request, self._issuer.issue(request))
            if type(result) is not Delivery or type(result.code) is not ReceiptCode:
                raise ToolOutcomeUnknown
            # An unsigned refusal could conceal a committed delivery.
            if (
                result.code not in (ReceiptCode.CONFIRMED, ReceiptCode.ALREADY_CONFIRMED)
                or type(result.receipt) is not SignedReceipt
                or not result.receipt.verifies(
                    self._issuer.target, request, self._trusted, self._verify
                )
            ):
                raise ToolOutcomeUnknown
            return ConnectorReceipt(
                operation_id=request.request_id,
                code=result.code,
                provider_reference=result.receipt.reference,
            )
        except Exception:
            raise ToolOutcomeUnknown from None
