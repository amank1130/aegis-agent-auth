"""Synthetic payment lab. Only register Payments.submit behind GuardedExecutor."""

import hmac
import json
import secrets
import sqlite3
import time
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from threading import BoundedSemaphore
from typing import Literal

from pydantic import Field

from aegis import (
    AgentIdentity,
    AuthorizationContext,
    ExecutionResult,
    FrozenObject,
    GuardedExecutor,
    Resource,
    ToolArguments,
)
from aegis.signed_delivery import Target


class BankingHost:
    """Bound contention before entering the executor. Never retry an execution."""

    def __init__(self, executor: GuardedExecutor):
        self.executor = executor
        self.slots = BoundedSemaphore(2)

    def execute(
        self, request: object, *, authentication: object, approval_reference: object = None
    ) -> ExecutionResult:
        with self.slots:
            return self.executor.execute(
                request, authentication=authentication, approval_reference=approval_reference
            )


@dataclass(frozen=True, slots=True, repr=False)
class Ticket:
    key: str
    digest: str
    issued: int
    expires: int
    tag: bytes

    def mac(self, secret: bytes) -> bytes:
        body = json.dumps(["lab.payment.v1", self.key, self.digest, self.issued, self.expires])
        return hmac.digest(secret, body.encode(), "sha256")


def now() -> int:
    return int(time.time())


class Transfer(ToolArguments):
    beneficiary: Literal["alice", "bob"]
    account: str = Field(pattern=r"^[a-z0-9-]{1,32}$")
    verification: str = Field(pattern=r"^[0-9a-f]{32}$")
    minor_units: int = Field(gt=0, le=1000000)
    currency: Literal["INR", "USD"]


def destination(*, action: str, arguments: FrozenObject, identity: AgentIdentity) -> Resource:
    name = arguments["beneficiary"]
    if not isinstance(name, str):
        raise ValueError("Invalid beneficiary")
    return Resource(kind="account", identifier=name)


class Ledger:
    """Separate trusted SQLite files for provider decisions and local receipts."""

    def __init__(self, path: Path):
        self.path = path.resolve()
        with closing(sqlite3.connect(self.path)) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS decisions "
                "(id TEXT PRIMARY KEY, digest TEXT NOT NULL, result TEXT NOT NULL)"
            )

    def connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True)

    def lookup(self, key: str, digest: str) -> str | None:
        with closing(self.connect()) as db:
            row = db.execute("SELECT digest,result FROM decisions WHERE id=?", (key,)).fetchone()
            if row is None:
                return None
            if row[0] != digest:
                raise ValueError("Payment mismatch")
            return str(row[1])

    def decide(self, key: str, digest: str, result: str) -> str:
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "INSERT INTO decisions VALUES(?,?,?) ON CONFLICT(id) DO NOTHING",
                (key, digest, result),
            )
            row = db.execute("SELECT digest,result FROM decisions WHERE id=?", (key,)).fetchone()
            if row is None or row[0] != digest:
                raise ValueError("Payment mismatch")
            return str(row[1])


class Provider(Ledger):
    """A committed paid row IS the synthetic debit. No external side effects."""

    def __init__(self, path: Path, secret: bytes, clock: Callable[[], int] = now):
        if type(secret) is not bytes or len(secret) != 32:
            raise ValueError("Invalid lab key")
        super().__init__(path)
        self.secret = secret
        self.clock = clock
        with closing(self.connect()) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS settlements "
                "(id TEXT PRIMARY KEY, accepted INTEGER NOT NULL)"
            )

    def charge(self, ticket: Ticket) -> str:
        return self._settle(ticket, closing_expired=False)

    def close_expired(self, ticket: Ticket) -> str:
        return self._settle(ticket, closing_expired=True)

    def _settle(self, ticket: Ticket, *, closing_expired: bool) -> str:
        if type(ticket) is not Ticket or not hmac.compare_digest(
            ticket.mac(self.secret), ticket.tag
        ):
            raise ValueError("Invalid payment authentication")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            current = self.clock()
            if type(current) is not int or current < ticket.issued:
                raise ValueError("Invalid provider clock")
            row = db.execute(
                "SELECT digest,result FROM decisions WHERE id=?", (ticket.key,)
            ).fetchone()
            if row and row[0] != ticket.digest:
                raise ValueError("Payment mismatch")
            if closing_expired:
                if current < ticket.expires + 30:
                    raise ValueError("Settlement too early")
                result = "unpaid"
            else:
                if current >= ticket.expires:
                    raise ValueError("Expired payment")
                if current >= ticket.issued + 5400:
                    raise ValueError("Outside provider key window")
                result = "paid-" + secrets.token_hex(16)
            if row:
                return str(row[1])
            db.execute("INSERT INTO decisions VALUES(?,?,?)", (ticket.key, ticket.digest, result))
            if not closing_expired:
                db.execute("INSERT INTO settlements VALUES(?,?)", (ticket.key, current))
            return result

    def finalize_unpaid(self, key: str, digest: str) -> str:
        # Provider-only settlement step. Races atomically with delayed charges.
        return self.decide(key, digest, "unpaid")


class Payments:
    def __init__(
        self,
        directory: Path,
        provider: Provider,
        target: Target,
        secret: bytes,
        clock: Callable[[], int] = now,
    ):
        self.secret = secret
        self.clock = clock
        self.provider = provider
        self.target = target
        self.local = Ledger(directory / "receipts.db")
        with closing(self.local.connect()) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS attempts "
                "(id TEXT PRIMARY KEY, digest TEXT NOT NULL, amount INTEGER NOT NULL, "
                "currency TEXT NOT NULL, beneficiary TEXT NOT NULL, account TEXT NOT NULL, "
                "issued INTEGER NOT NULL, expires INTEGER NOT NULL, tag BLOB NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS recipients "
                "(name TEXT PRIMARY KEY, account TEXT NOT NULL, version TEXT NOT NULL)"
            )
            db.execute("CREATE TABLE IF NOT EXISTS invoices (id TEXT PRIMARY KEY)")

            db.execute(
                "CREATE TABLE IF NOT EXISTS retry (slot INTEGER PRIMARY KEY, id TEXT UNIQUE)"
            )

    def verify_destination(self, name: str, account: str) -> str:
        """Host-only fixture for independent verification of a synthetic account."""
        version = secrets.token_hex(16)
        with closing(self.local.connect()) as db, db:
            db.execute("INSERT OR REPLACE INTO recipients VALUES(?,?,?)", (name, account, version))
        return version

    def new_invoice(self) -> str:
        """Only the trusted host can introduce a distinct purchase."""
        key = "order-" + secrets.token_hex(16)
        with closing(self.local.connect()) as db, db:
            db.execute("INSERT INTO invoices VALUES(?)", (key,))
        return key

    def retry_id(self) -> str:
        """One replacement per invoice, issued only after durable finality."""
        with closing(self.local.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute(
                "SELECT 1 FROM attempts JOIN decisions USING(id,digest) "
                "WHERE id='invoice-1' AND result='unpaid'"
            ).fetchone():
                raise ValueError("No final unpaid decision")
            db.execute(
                "INSERT INTO retry VALUES(1,?) ON CONFLICT(slot) DO NOTHING",
                ("retry-" + secrets.token_hex(24),),
            )
            return str(db.execute("SELECT id FROM retry WHERE slot=1").fetchone()[0])

    def submit(self, request: AuthorizationContext) -> str:
        key, _, digest = self.target.snapshot(request)
        # Commit intent first. Even a fresh approval cannot resend an old ID.
        with closing(self.local.connect()) as db, db:
            args = Transfer.model_validate(request.model_dump(mode="json")["arguments"])
            terms = (args.minor_units, args.currency, args.beneficiary, args.account)
            db.execute("BEGIN IMMEDIATE")
            if args.currency != "INR" or args.minor_units > 15_000:
                raise ValueError("Outside transfer limits")
            if not db.execute(
                "SELECT 1 FROM recipients WHERE name=? AND account=? AND version=?",
                (args.beneficiary, args.account, args.verification),
            ).fetchone():
                raise ValueError("Unverified destination")
            reserved = db.execute(
                "SELECT COALESCE(SUM(amount),0) FROM attempts "
                "LEFT JOIN decisions USING(id,digest) WHERE result IS NULL OR result != 'unpaid'"
            ).fetchone()[0]
            if reserved + args.minor_units > 25_000:
                raise ValueError("Cumulative budget exceeded")
            if (
                key != "invoice-1"
                and not db.execute("SELECT 1 FROM invoices WHERE id=?", (key,)).fetchone()
            ):
                prior = db.execute(
                    "SELECT amount,currency,beneficiary,account FROM attempts "
                    "JOIN decisions USING(id,digest) WHERE id='invoice-1' AND result='unpaid' "
                    "AND EXISTS(SELECT 1 FROM retry WHERE slot=1 AND id=?)",
                    (key,),
                ).fetchone()
                if prior != terms:
                    raise ValueError("Previous payment unresolved or terms changed")
            issued = self.clock()
            if type(issued) is not int:
                raise ValueError("Invalid host clock")
            unsigned = Ticket(key, digest, issued, issued + 7200, b"")
            tag = unsigned.mac(self.secret)
            db.execute(
                "INSERT INTO attempts VALUES(?,?,?,?,?,?,?,?,?)",
                (key, digest, *terms, issued, unsigned.expires, tag),
            )
        self.provider.charge(Ticket(key, digest, issued, unsigned.expires, tag))
        result = self.reconcile(request)
        if not result.startswith("paid-"):
            raise RuntimeError("Payment unconfirmed")
        return result

    def ticket(self, request: AuthorizationContext) -> Ticket:
        """Trusted host only. Never mint a fresh deadline during recovery."""
        key, _, digest = self.target.snapshot(request)
        with closing(self.local.connect()) as db:
            row = db.execute(
                "SELECT issued,expires,tag FROM attempts WHERE id=? AND digest=?", (key, digest)
            ).fetchone()
            if row is None:
                raise ValueError("Missing intent")
            return Ticket(key, digest, *row)

    def reconcile(self, request: AuthorizationContext) -> str:
        """Trusted host lookup. Never charge or issue an approval."""
        try:
            key, _, digest = self.target.snapshot(request)
            with closing(self.local.connect()) as db:
                if not db.execute(
                    "SELECT 1 FROM attempts WHERE id=? AND digest=?", (key, digest)
                ).fetchone():
                    return "uncertain"
            cached = self.local.lookup(key, digest)
            result = cached if cached is not None else self.provider.lookup(key, digest)
            if result is None:
                return "uncertain"
            if result != "unpaid" and not (
                len(result) == 37
                and result.startswith("paid-")
                and all(c in "0123456789abcdef" for c in result[5:])
            ):
                return "uncertain"
            if cached is None and self.local.decide(key, digest, result) != result:
                return "uncertain"
            return result
        except Exception:
            return "uncertain"
