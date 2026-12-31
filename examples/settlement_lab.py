"""Offline settlement fixture for a single payer with no reliable negative lookup."""

import hashlib
import hmac
import json
import re
import sqlite3
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass, replace

from aegis import ApproverIdentity, AuthorizationContext
from examples.banking_lab import POSTING_LAG, Payments, Provider, Ticket

LAG = POSTING_LAG
MARGIN = 30
Row = tuple[str, str, str, int, int]


@dataclass(frozen=True, slots=True, repr=False)
class Report:
    payer: str
    start: int
    through: int
    generated: int
    final: bool
    has_ids: bool
    rows: tuple[Row, ...]
    tag: bytes = b""

    def mac(self, key: bytes) -> bytes:
        body = json.dumps(
            [
                "settlement.inr.v2",
                self.payer,
                self.start,
                self.through,
                self.generated,
                self.final,
                self.has_ids,
                self.rows,
            ]
        )
        return hmac.digest(key, body.encode(), "sha256")


def batch(
    provider: Provider, payer: str, key: bytes, start: int, through: int, *, final: bool = True
) -> Report:
    """Trusted provider fixture. A paid debit posts three days after acceptance."""
    if payer != provider.payer:
        raise ValueError("Wrong payer")
    with closing(provider.connect()) as db:
        db.execute("BEGIN IMMEDIATE")
        generated = provider.clock()
        rows: list[Row] = []
        for op, digest, receipt, accepted, amount in db.execute(
            "SELECT id,digest,result,accepted,amount FROM decisions "
            "LEFT JOIN settlements USING(id) "
            "WHERE result LIKE 'paid-%' ORDER BY id"
        ):
            if type(accepted) is not int:
                raise ValueError("Missing settlement metadata")
            posted = accepted + LAG
            if start <= posted <= min(through, generated):
                rows.append((op, digest, receipt, posted, amount))
    report = Report(payer, start, through, generated, final, True, tuple(rows))
    return replace(report, tag=report.mac(key))


class SettlementReview:
    """Trusted host capability. Never register report issuance or review as agent tools."""

    def __init__(
        self,
        payments: Payments,
        payer: str,
        report_key: bytes,
        *,
        expiry_enforced: bool,
        verify: Callable[[object], ApproverIdentity | None],
        reviewer: ApproverIdentity,
    ):
        if (
            not payer
            or payer != payments.provider.payer
            or type(report_key) is not bytes
            or len(report_key) != 32
            or report_key == payments.secret
            or type(expiry_enforced) is not bool
        ):
            raise ValueError("Invalid settlement configuration")
        self.payments = payments
        self.bank_uri = payments.provider.bank_uri + "?mode=ro"
        self.ledger_id = payments.provider.ledger_id
        self.payer = payer
        self.key = report_key
        self.expiry_enforced = expiry_enforced
        self.verify = verify
        self.reviewer = reviewer
        with closing(payments.local.connect()) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS settlement_evidence "
                "(id TEXT, digest TEXT, kind TEXT, evidence TEXT, recorded INTEGER, "
                "PRIMARY KEY(id,digest,kind))"
            )

    def _ticket(self, request: AuthorizationContext) -> Ticket:
        ticket = self.payments.ticket(request)
        if not hmac.compare_digest(ticket.mac(self.payments.secret), ticket.tag):
            raise ValueError("Invalid stored ticket")
        return ticket

    def _validate(self, ticket: Ticket, report: Report, now: int) -> dict[str, Row]:
        if (
            type(report) is not Report
            or type(report.rows) is not tuple
            or any(type(row) is not tuple for row in report.rows)
            or type(report.tag) is not bytes
            or not hmac.compare_digest(report.mac(self.key), report.tag)
            or report.payer != self.payer
            or report.final is not True
            or report.has_ids is not True
            or any(
                type(t) is not int for t in (report.start, report.through, report.generated, now)
            )
            or not 0 <= report.start <= ticket.issued
            or not ticket.expires + MARGIN + LAG <= report.through <= report.generated <= now
        ):
            raise ValueError("Insufficient settlement evidence")
        index = {}
        receipts = set()
        for row in report.rows:
            op, digest, receipt, posted, amount = row
            if (
                type(op) is not str
                or not op.strip()
                or op in index
                or (digest == ticket.digest and op != ticket.key)
                or not re.fullmatch("[0-9a-f]{64}", digest)
                or not re.fullmatch("paid-[0-9a-f]{32}", receipt)
                or receipt in receipts
                or type(posted) is not int
                or type(amount) is not int
                or not 0 < amount <= 15_000
                or not report.start <= posted <= report.through
            ):
                raise ValueError("Invalid settlement row")
            index[op] = row
            receipts.add(receipt)
        return index

    def _check_credits(self, report: Report, rows: dict[str, Row]) -> str:
        """Read a consistent snapshot directly from the bank, never from the report generator."""
        with closing(sqlite3.connect(self.bank_uri, uri=True)) as bank:
            bank.execute("BEGIN")
            if bank.execute("SELECT payer,ledger FROM identity").fetchall() != [
                (self.payer, self.ledger_id)
            ]:
                raise ValueError("Unexpected bank account")
            period = (report.start, report.through)
            count, total = bank.execute(
                "SELECT COUNT(*),COALESCE(SUM(amount),0) FROM credits WHERE posted BETWEEN ? AND ?",
                period,
            ).fetchone()
            if count != len(rows) or total != sum(row[4] for row in rows.values()):
                raise ValueError("Batch totals disagree")
            fingerprint = hashlib.sha256(report.tag)
            fingerprint.update(json.dumps([self.ledger_id, count, total]).encode())
            for credit in bank.execute(
                "SELECT id,digest,receipt,posted,amount FROM credits "
                "WHERE posted BETWEEN ? AND ? ORDER BY id",
                period,
            ):
                if rows.get(credit[0]) != credit:
                    raise ValueError("Batch entries disagree")
                fingerprint.update(json.dumps(credit).encode())
            return fingerprint.hexdigest()

    def reconcile(self, request: AuthorizationContext, report: Report) -> str:
        try:
            ticket = self._ticket(request)
            with closing(self.payments.local.connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                now = self.payments.clock()
                rows = self._validate(ticket, report, now)
                evidence = self._check_credits(report, rows)
                controls = 0
                for op, digest, receipt, issued, expires, amount in db.execute(
                    "SELECT id,digest,result,issued,expires,amount FROM attempts "
                    "JOIN decisions USING(id,digest) "
                    "WHERE id!=? AND result LIKE 'paid-%' AND issued>=? AND expires+?<=? "
                    "AND NOT EXISTS (SELECT 1 FROM settlement_evidence AS e "
                    "WHERE e.id=attempts.id AND e.kind='final_report')",
                    (ticket.key, report.start, LAG, report.through),
                ):
                    if (
                        op not in rows
                        or rows[op][1:3] != (digest, receipt)
                        or rows[op][4] != amount
                        or not issued <= rows[op][3] - LAG < expires
                    ):
                        return "uncertain"
                    controls += 1
                if not controls:
                    return "uncertain"
                hit = rows.get(ticket.key)
                if hit is not None:
                    if (
                        hit[1] != ticket.digest
                        or hit[4] != ticket.amount
                        or not ticket.issued <= hit[3] - LAG < ticket.expires
                    ):
                        return "uncertain"
                    result = hit[2]
                elif self.expiry_enforced:
                    result = "unpaid"
                else:
                    return "uncertain"
                previous = db.execute(
                    "SELECT digest,result FROM decisions WHERE id=?", (ticket.key,)
                ).fetchone()
                if previous:
                    return result if previous == (ticket.digest, result) else "uncertain"
                db.execute(
                    "INSERT INTO settlement_evidence VALUES(?,?,?,?,?)",
                    (
                        ticket.key,
                        ticket.digest,
                        "final_report",
                        evidence,
                        now,
                    ),
                )
                db.execute(
                    "INSERT INTO decisions VALUES(?,?,?)", (ticket.key, ticket.digest, result)
                )
                return result
        except Exception:
            return "uncertain"

    def accept_risk(self, request: AuthorizationContext, authentication: object) -> bool:
        """Record accountability only. No debit, budget release or replacement ID."""
        try:
            actor = self.verify(authentication)
            if type(actor) is not ApproverIdentity or actor != self.reviewer:
                return False
            ticket = self._ticket(request)
            with closing(self.payments.local.connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                if db.execute("SELECT 1 FROM decisions WHERE id=?", (ticket.key,)).fetchone():
                    return False
                db.execute(
                    "INSERT INTO settlement_evidence VALUES(?,?,?,?,?)",
                    (
                        ticket.key,
                        ticket.digest,
                        "risk_accepted_by",
                        actor.approver_id,
                        self.payments.clock(),
                    ),
                )
            return True
        except Exception:
            return False
