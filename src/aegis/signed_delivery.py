"""Receiver-bound Ed25519 authorization and durable SQLite delivery receipts."""

import hashlib
import os
import re
import secrets
import sqlite3
import threading
import time
from collections.abc import Callable
from contextlib import ExitStack, closing
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from aegis import _checkpoint
from aegis._checkpoint import CheckpointError as CheckpointError
from aegis.approval.binding import canonical
from aegis.errors import ToolOutcomeUnknown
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


class RecoveryState(StrEnum):
    IN_PROGRESS = "IN_PROGRESS"
    BUSY = "BUSY"
    NOT_FOUND = "NOT_FOUND"


# Only the SQLite writer can register an operation. Never infer its identity
# from lock contention alone. The PID excludes entries inherited across fork.
_active: dict[tuple[int, Path, str, str], tuple[str, object]] = {}
_active_lock = threading.Lock()


def _after_fork() -> None:
    global _active_lock
    _active_lock = threading.Lock()
    _active.clear()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


def _forget(identity: tuple[int, Path, str, str], marker: tuple[str, object]) -> None:
    with _active_lock:
        if _active.get(identity) is marker:
            del _active[identity]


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
        *,
        checkpoint: Path | None = None,
        checkpoint_max_bytes: int = _checkpoint.DEFAULT_IMAGE_LIMIT,
    ):
        self.target = target
        self._path = path.resolve()
        self._blocks = _checkpoint.BlockCache(checkpoint_max_bytes)
        self._checkpoint = checkpoint.resolve() if checkpoint is not None else None
        if self._checkpoint == self._path:
            raise ValueError("Use a separate checkpoint file")
        self._issuers = frozenset(_key(k) for k in issuers)
        self._receipt_key = _key(receipt_key)
        self._trusted = frozenset(_key(k) for k in previous_receipt_keys) | {receipt_key}
        if self._trusted & self._issuers:
            raise ValueError("Separate authorization and receipt keys required")
        self._sign = sign
        self._verify = verify
        if self._checkpoint is not None:
            with closing(self._connect()) as db:
                db.execute("BEGIN")
                _checkpoint.verify(db, self._checkpoint, self._blocks)
            return
        with closing(sqlite3.connect(self._path)) as db:
            _checkpoint.verify(db, None)
            db.execute("CREATE TABLE IF NOT EXISTS revoked_issuers (key BLOB PRIMARY KEY)")
            db.execute(
                "CREATE TABLE IF NOT EXISTS signed_deliveries (receiver TEXT, op TEXT, "
                "body BLOB, digest TEXT, key BLOB, ref TEXT, sig BLOB, PRIMARY KEY(receiver,op))"
            )

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path.as_uri() + "?mode=rw", uri=True)

    def enroll_checkpoint(self, path: Path) -> None:
        """Once, offline, after independently validating the baseline database."""
        checkpoint = path.resolve()
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            _checkpoint.enroll(db, checkpoint)
        self._checkpoint = checkpoint

    def set_incremental_checkpoint(self, *, enabled: bool) -> None:
        """Offline conversion of a verified witness. Never re-enroll on mismatch."""
        if type(enabled) is not bool:
            raise TypeError("Expected a boolean")
        if self._checkpoint is None:
            raise CheckpointError("Enroll a checkpoint before conversion")
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            previous = _checkpoint.verify(db, self._checkpoint, self._blocks)
            _checkpoint.advance(db, self._checkpoint, previous, self._blocks, incremental=enabled)
        if not enabled:
            self._blocks = _checkpoint.BlockCache(self._blocks.max_bytes)

    def revoke(self, key: bytes) -> None:
        """Administrative only. Persistently revoke the key for all workers sharing this DB."""
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            previous = _checkpoint.verify(db, self._checkpoint, self._blocks)
            db.execute("INSERT OR IGNORE INTO revoked_issuers VALUES (?)", (_key(key),))
            _checkpoint.advance(db, self._checkpoint, previous, self._blocks)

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
            db.execute("BEGIN")
            _checkpoint.verify(db, self._checkpoint, self._blocks)
            return self._lookup(db, *self.target.snapshot(request))

    def probe(self, request: AuthorizationContext) -> Delivery | RecoveryState:
        """Report a known local operation separately from unknown writer contention."""
        snapshot = self.target.snapshot(request)
        # This probe never writes. Closing releases the reservation without a
        # COMMIT that can contend with another process reading the same inbox.
        with closing(self._connect()) as db:
            db.execute("PRAGMA busy_timeout=0")
            try:
                db.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError as error:
                if error.sqlite_errorcode == sqlite3.SQLITE_BUSY:
                    op, _, digest = snapshot
                    with _active_lock:
                        active = _active.get((os.getpid(), self._path, self.target.receiver, op))
                    if active is not None:
                        if active[0] != digest:
                            return Delivery(ReceiptCode.CONFLICT)
                        return RecoveryState.IN_PROGRESS
                    return RecoveryState.BUSY
                raise
            _checkpoint.verify(db, self._checkpoint, self._blocks)
            return self._lookup(db, *snapshot) or RecoveryState.NOT_FOUND

    def accept(self, request: AuthorizationContext, permit: object) -> Delivery:
        return self.accept_batch(((request, permit),))[0]

    def accept_batch(
        self, items: tuple[tuple[AuthorizationContext, object], ...]
    ) -> tuple[Delivery, ...]:
        """Commit one to four independently authorized SQLite requests as a unit."""
        if type(items) is not tuple or not 1 <= len(items) <= 4:
            raise ValueError("Expected one to four request/permit pairs")
        refused = (Delivery(ReceiptCode.REFUSED),) * len(items)
        snapshots: dict[str, tuple[bytes, str]] = {}
        order: list[str] = []
        credentials: list[tuple[bytes, int]] = []
        try:
            for item in items:
                if type(item) is not tuple or len(item) != 2:
                    return refused
                request, permit = item
                if type(permit) is not Permit:
                    return refused
                op, body, digest = self.target.snapshot(request)
                key = _key(permit.public_key)
                proof = Permit(key, permit.issued, permit.nonce, permit.signature)
                if (
                    key not in self._issuers
                    or self._verify(key, proof.message(digest), _signature(proof.signature))
                    is not True
                    or snapshots.setdefault(op, (body, digest)) != (body, digest)
                ):
                    return refused
                credentials.append((key, proof.issued))
                order.append(op)
        except Exception:
            return refused

        def expired() -> bool:
            now = int(time.time())
            return any(not 0 <= now - issued < 30 for _, issued in credentials)

        with ExitStack() as cleanup, closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            previous = _checkpoint.verify(db, self._checkpoint, self._blocks)
            if expired() or any(
                db.execute("SELECT 1 FROM revoked_issuers WHERE key=?", (key,)).fetchone()
                for key, _ in credentials
            ):
                return refused
            results: dict[str, Delivery] = {}
            for op, (body, digest) in snapshots.items():
                prior = self._lookup(db, op, body, digest)
                if prior is not None:
                    if prior.code == ReceiptCode.CONFLICT:
                        return (prior,) * len(items)
                    results[op] = prior
            changed = False
            for op, (body, digest) in snapshots.items():
                if op in results:
                    continue
                identity = (os.getpid(), self._path, self.target.receiver, op)
                marker = (digest, object())
                cleanup.callback(_forget, identity, marker)
                with _active_lock:
                    _active[identity] = marker
                ref = secrets.token_hex(32)
                msg = SignedReceipt(self._receipt_key, ref, b"").message(digest)
                receipt = SignedReceipt(self._receipt_key, ref, _signature(self._sign(msg)))
                if not self._valid(receipt, digest):
                    raise ValueError("Invalid receiver signing configuration")
                db.execute(
                    "INSERT INTO signed_deliveries VALUES (?,?,?,?,?,?,?)",
                    (
                        self.target.receiver,
                        op,
                        body,
                        digest,
                        self._receipt_key,
                        ref,
                        receipt.signature,
                    ),
                )
                results[op] = Delivery(ReceiptCode.CONFIRMED, receipt)
                changed = True
            if expired():
                db.rollback()
                return refused
            if changed:
                _checkpoint.advance(db, self._checkpoint, previous, self._blocks)

        replies = []
        for op in order:
            replies.append(results[op])
            results[op] = Delivery(ReceiptCode.ALREADY_CONFIRMED, results[op].receipt)
        return tuple(replies)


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

    def reconcile(
        self,
        request: AuthorizationContext,
        lookup: Callable[[AuthorizationContext], Delivery | RecoveryState],
    ) -> ConnectorReceipt:
        """Confirm a prior commit without signing, sending or consuming another approval."""
        try:
            return self._confirmed(request, lookup(request))
        except Exception:
            raise ToolOutcomeUnknown from None

    def __call__(self, request: AuthorizationContext) -> ConnectorReceipt:
        try:
            return self._confirmed(request, self._send(request, self._issuer.issue(request)))
        except Exception:
            raise ToolOutcomeUnknown from None

    def _confirmed(self, request: AuthorizationContext, result: object) -> ConnectorReceipt:
        if (
            type(result) is not Delivery
            or type(result.code) is not ReceiptCode
            or result.code not in (ReceiptCode.CONFIRMED, ReceiptCode.ALREADY_CONFIRMED)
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
