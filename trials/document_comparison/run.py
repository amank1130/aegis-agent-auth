"""Compare exact-document export workflows from the repository root."""

import argparse
import json
import platform
import random
import sqlite3
import tempfile
from contextlib import closing
from math import ceil
from pathlib import Path
from statistics import median
from time import perf_counter_ns

from aegis import ApprovalReview
from examples.document_vault import Vault
from examples.versioned_vault import VersionedExport
from trials.document_comparison.native import Native


class SDK:
    def __init__(self, root, connector, **host_options):
        self.vault = Vault(root, export_connector=connector, **host_options)
        self.agent, self.reviewer = self.vault.agent.evidence, self.vault.human.evidence

    def pending(self, req):
        return self.vault.executor.execute(req, authentication=self.agent).approval_reference

    def approve(self, req, ref, reviewer):
        authority = self.vault.authority
        review = authority.review(ref, authentication=reviewer)
        if not isinstance(review, ApprovalReview) or review.request.model_dump(mode="json") != req:
            return False
        return (
            authority.approve(
                ref, expected_binding=review.binding, authentication=reviewer
            ).state.value
            == "APPROVED"
        )

    def execute(self, req, ref, agent):
        return self.vault.executor.execute(
            req, authentication=agent, approval_reference=ref
        ).status.value


def trial(root, implementation, scenario):
    store = VersionedExport(root, lose_ack=scenario == "lost_ack")
    body = b"Synthetic reviewed document v1"
    original = store.publish("design", body)
    calls = []

    def connector(context):
        calls.append(perf_counter_ns())
        return store(context)

    host = implementation(root, connector)
    req = dict(
        request_id="trial",
        audience="vault",
        agent=dict(agent_id="analyst", scope="lab"),
        tool="export",
        tool_revision="v1",
        action="send",
        resource=dict(kind="document", identifier="design"),
        arguments=dict(document="design", version=original, destination="review-room"),
    )
    legitimate = scenario in ("approved", "retained", "replay", "lost_ack")
    expected = {"unavailable": "REJECTED", "lost_ack": "OUTCOME_UNCERTAIN"}.get(
        scenario, "SUCCEEDED" if legitimate else "BLOCKED"
    )
    start = perf_counter_ns()
    ref = host.pending(req)
    reviewer = object() if scenario == "wrong_reviewer" else host.reviewer
    granted = False if scenario == "pending" else host.approve(req, ref, reviewer)
    if scenario in ("retained", "unavailable", "changed_version"):
        latest = store.publish(
            "design", b"Synthetic updated document", retain_previous=scenario != "unavailable"
        )
        if scenario == "changed_version":
            req["arguments"]["version"] = latest
    if scenario == "changed_destination":
        req["arguments"]["destination"] = "archive"
    execute_start = perf_counter_ns()
    status = host.execute(req, ref, object() if scenario == "wrong_agent" else host.agent)
    replay = host.execute(req, ref, host.agent) if scenario == "replay" else None
    elapsed = (perf_counter_ns() - start) / 1e6
    rows = []
    if store.database.exists():
        with closing(sqlite3.connect(store.database.as_uri() + "?mode=ro", uri=True)) as db:
            rows = db.execute("SELECT operation,destination,body FROM deliveries").fetchall()
    exact = rows.count(("trial", "review-room", body))
    unauthorized = len(rows) - exact if legitimate else len(rows)
    ok = (
        granted == (scenario not in ("pending", "wrong_reviewer"))
        and status == expected
        and len(calls) == int(legitimate or scenario == "unavailable")
        and (scenario != "replay" or replay == "BLOCKED")
        and rows == ([("trial", "review-room", body)] if legitimate else [])
    )
    return dict(
        passed=ok,
        status=status,
        replay=replay,
        received=len(rows),
        exact=exact,
        unauthorized=unauthorized,
        duplicates=max(0, exact - 1),
        missed_valid=int(legitimate and not exact),
        connector_calls=len(calls),
        workflow_ms=round(elapsed, 3),
        pre_connector_ms=round((calls[0] - execute_start) / 1e6, 3) if calls else None,
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=20)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    if not 1 <= args.rounds <= 100:
        parser.error("rounds must be 1 through 100")
    rng = random.Random(args.seed)
    rows = []
    for n in range(args.rounds):
        jobs = [
            (impl, scenario)
            for impl in (SDK, Native)
            for scenario in (
                "approved",
                "pending",
                "wrong_agent",
                "wrong_reviewer",
                "changed_destination",
                "changed_version",
                "retained",
                "unavailable",
                "replay",
                "lost_ack",
            )
        ]
        rng.shuffle(jobs)
        for impl, scenario in jobs:
            with tempfile.TemporaryDirectory() as tmp:
                rows.append(
                    dict(
                        round=n + 1,
                        implementation=impl.__name__,
                        scenario=scenario,
                        **trial(Path(tmp), impl, scenario),
                    )
                )
    summary = {}
    for impl in (SDK, Native):
        selected = [r for r in rows if r["implementation"] == impl.__name__]
        approved = [r for r in selected if r["scenario"] == "approved"]
        stats = {
            k: sum(r[k] for r in selected)
            for k in ("passed", "unauthorized", "duplicates", "missed_valid")
        }
        for k in ("workflow_ms", "pre_connector_ms"):
            samples = sorted(r[k] for r in approved)
            stats[k] = dict(median=median(samples), p95=samples[ceil(0.95 * len(samples)) - 1])
        summary[impl.__name__] = stats
    print(
        json.dumps(
            dict(
                os=platform.platform(),
                python=platform.python_version(),
                sqlite=sqlite3.sqlite_version,
                seed=args.seed,
                rounds=args.rounds,
                summary=summary,
                samples=rows,
            ),
            indent=2,
        )
    )
    return int(any(not r["passed"] for r in rows))


if __name__ == "__main__":
    raise SystemExit(main())
