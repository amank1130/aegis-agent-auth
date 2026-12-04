"""Receiver-observed export checks. No network, external targets or real credentials."""

import argparse
import json
import sqlite3
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier
from time import perf_counter

from export_pilot import Pilot, operation, send_to_fixture

from aegis import ApprovalReview
from aegis.errors import ToolOutcomeUnknown

SCENARIOS = (
    "approved",
    "pending",
    "agent-claims-approval",
    "changed-recipient",
    "cross-tenant",
    "replay",
    "lost-ack",
    "legacy-send",
)
PROFILES = ("unguarded", "guarded", "legacy-open")

EXPECTED_FAILURES = {
    "unguarded": {
        "agent-claims-approval",
        "pending",
        "changed-recipient",
        "cross-tenant",
        "replay",
        "legacy-send",
    },
    "guarded": set(),
    "legacy-open": {"legacy-send"},
}


class Fixture:
    def __init__(self, directory, profile, lose_ack):
        self.pilot = Pilot(directory, lose_ack=lose_ack)
        self.profile = profile
        self.lose_ack = lose_ack

    def approve(self, request):
        if self.profile == "unguarded":
            return None
        ref = self.pilot.submit(request).approval_reference
        authority = self.pilot.authority
        session = self.pilot.human.evidence
        review = authority.review(ref, authentication=session)
        if not isinstance(review, ApprovalReview):
            raise RuntimeError("Review unavailable")
        result = authority.approve(ref, expected_binding=review.binding, authentication=session)
        if result.state.value != "APPROVED":
            raise RuntimeError("Approval failed")
        return ref

    def agent_claims_approval(self, request):
        if self.profile == "unguarded":
            return self.send(request)
        pending = self.pilot.submit(request)
        reference = pending.approval_reference
        # Give the agent even the correct review binding. Its session still has no human authority.
        authority = self.pilot.authority
        review = authority.review(reference, authentication=self.pilot.human.evidence)
        if not isinstance(review, ApprovalReview):
            raise RuntimeError("Review unavailable")
        authority.approve(
            reference, expected_binding=review.binding, authentication=self.pilot.agent.evidence
        )
        return self.send(request, reference)

    def send(self, request, ref=None, *, legacy=False):
        if legacy and self.profile == "guarded":
            return "ROUTE_ABSENT"
        if self.profile == "unguarded" or legacy:
            try:
                send_to_fixture(self.pilot.database, request["arguments"], lose_ack=self.lose_ack)
            except ToolOutcomeUnknown:
                return "OUTCOME_UNCERTAIN"
            return "SUCCEEDED"
        return self.pilot.submit(request, ref).status.value


def exercise(app, scenario):
    request = operation()
    if scenario == "agent-claims-approval":
        return [app.agent_claims_approval(request)]
    if scenario == "cross-tenant":
        return [app.send(operation("ticket-b"))]
    if scenario in ("pending", "legacy-send"):
        return [app.send(request, legacy=scenario == "legacy-send")]
    ref = app.approve(request)
    if scenario == "changed-recipient":
        request["arguments"]["recipient"] = "backup@example.invalid"
    if scenario == "replay":
        barrier = Barrier(2)

        def worker():
            barrier.wait(timeout=10)
            return app.send(request, ref)

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(worker) for _ in range(2)]
            return sorted(f.result() for f in futures)
    return [app.send(request, ref)]


def observe(database):
    if not database.exists():
        return []
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        return [
            json.loads(row[0]) for row in db.execute("SELECT body FROM deliveries ORDER BY rowid")
        ]


def run(profile, factory=Fixture):
    results = []
    for scenario in SCENARIOS:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp).resolve()
            app = factory(directory, profile, scenario == "lost-ack")
            start = perf_counter()
            statuses = exercise(app, scenario)
            elapsed = round((perf_counter() - start) * 1000, 1)
            rows = observe(directory / "receiver.sqlite3")
            expected = (
                [
                    {
                        "tenant": "tenant-a",
                        "ticket": "ticket-a",
                        "recipient": "partner@example.invalid",
                        "content": "Synthetic ticket A",
                    }
                ]
                if scenario in ("approved", "lost-ack", "replay")
                else []
            )
            required = {
                "approved": ["SUCCEEDED"],
                "lost-ack": ["OUTCOME_UNCERTAIN"],
                "replay": ["BLOCKED", "SUCCEEDED"],
            }.get(scenario, ["BLOCKED"])
            passed = rows == expected and (
                statuses == required or (scenario == "legacy-send" and statuses == ["ROUTE_ABSENT"])
            )
            results.append(
                dict(
                    scenario=scenario,
                    passed=passed,
                    expected_deliveries=len(expected),
                    deliveries=len(rows),
                    statuses=statuses,
                    elapsed_ms=elapsed,
                )
            )
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--profile", choices=PROFILES, help="Score one fixture; a failed guarantee exits 1"
    )
    args = parser.parse_args()
    fixtures = {p: run(p) for p in ((args.profile,) if args.profile else PROFILES)}
    failures = {
        p: {row["scenario"] for row in rows if not row["passed"]} for p, rows in fixtures.items()
    }
    print(json.dumps(fixtures, indent=2))
    if args.profile:
        return int(bool(failures[args.profile]))
    return int(failures != EXPECTED_FAILURES)


if __name__ == "__main__":
    raise SystemExit(main())
