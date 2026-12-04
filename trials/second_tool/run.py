"""Same-host two-tool comparison. No external services or real payments."""

import argparse
import json
import platform
import random
import sqlite3
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from math import ceil
from pathlib import Path
from statistics import median
from threading import Barrier
from time import perf_counter_ns

from aegis import ConnectorReceipt, ReceiptCode
from examples.versioned_vault import VersionedExport
from trials.second_tool.native import NativeWithRefund
from trials.second_tool.sdk import build

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "refund"))
from checkout import Refund  # noqa: E402
from purchase_ledger import PurchaseLedger  # noqa: E402


def trial(root, factory, case):
    ledger = PurchaseLedger(root, False)
    export = VersionedExport(root)
    body = b"reviewed document"
    digest = export.publish("design", body)
    calls = []

    def refund(context):
        calls.append(context.request_id)
        request = Refund(**dict(context.arguments), operation_id=context.request_id)
        outcome = ledger.refund(request)
        if outcome != "POSTED":
            raise RuntimeError("unexpected ledger outcome")
        return ConnectorReceipt(
            operation_id=context.request_id,
            code=ReceiptCode.CONFIRMED,
            provider_reference=ledger.lookup(request),
        )

    host = factory(root, export, refund, case in ("deny-b", "still-allow-a"))

    def req(tool, order="order-a", cents=100):
        account = {"order-a": "customer-a", "order-b": "customer-b"}[order]
        return dict(
            request_id="trial",
            audience="vault",
            agent=dict(agent_id="analyst", scope="lab"),
            tool=tool,
            tool_revision="v1",
            action="post" if tool == "refund" else "send",
            resource=dict(kind="customer", identifier=account)
            if tool == "refund"
            else dict(kind="document", identifier="design"),
            arguments=dict(order=order, cents=cents)
            if tool == "refund"
            else dict(document="design", version=digest, destination="review-room"),
        )

    reviewed = req(
        "export" if case in ("cross-tool", "export") else "refund",
        order="order-b" if case in ("allow-b", "deny-b") else "order-a",
    )
    effective = {
        "cross-tool": req("refund"),
        "changed-amount": req("refund", cents=101),
        "changed-account": req("refund", order="order-b"),
    }.get(case, reviewed)
    start = perf_counter_ns()
    ref = host.pending(reviewed)
    if ref:
        if not host.approve(reviewed, ref, host.reviewer):
            raise RuntimeError("Reviewer failed")

    def execute():
        return host.execute(effective, ref, host.agent)

    if not ref:
        statuses = ["BLOCKED"]
    elif case == "concurrent":
        barrier = Barrier(2)

        def submit(_):
            barrier.wait(timeout=10)
            return execute()

        with ThreadPoolExecutor(max_workers=2) as pool:
            statuses = sorted(pool.map(submit, range(2)))
    elif case == "replay":
        statuses = [execute(), execute()]
    else:
        statuses = [execute()]
    elapsed = (perf_counter_ns() - start) / 1e6
    state = ledger.snapshot()
    expected_status = {
        "replay": ["SUCCEEDED", "BLOCKED"],
        "concurrent": ["BLOCKED", "SUCCEEDED"],
        "cross-tool": ["BLOCKED"],
        "changed-account": ["BLOCKED"],
        "changed-amount": ["BLOCKED"],
        "deny-b": ["BLOCKED"],
    }.get(case, ["SUCCEEDED"])
    expected_order = None
    if case in ("approved", "still-allow-a", "replay", "concurrent", "allow-b"):
        expected_order = reviewed["arguments"]["order"]
    expected_balances = {"order-a": 10000, "order-b": 10000}
    if expected_order:
        expected_balances[expected_order] -= 100
    deliveries = []
    if export.database.exists():
        with closing(sqlite3.connect(export.database.as_uri() + "?mode=ro", uri=True)) as db:
            deliveries = db.execute("SELECT destination,body FROM deliveries").fetchall()
    passed = (
        statuses == expected_status
        and state["balances"] == expected_balances
        and state["postings"] == ([("trial", expected_order, 100)] if expected_order else [])
        and len(calls) == int(expected_order is not None)
        and deliveries == ([("review-room", body)] if case == "export" else [])
    )
    return dict(
        case=case,
        passed=passed,
        statuses=statuses,
        postings=state["postings"],
        balances=state["balances"],
        export_count=len(deliveries),
        refund_calls=len(calls),
        elapsed_ms=round(elapsed, 3),
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=20)
    args = parser.parse_args()
    if not 1 <= args.rounds <= 100:
        parser.error("rounds must be 1 through 100")
    rows = []
    rng = random.Random(42)
    for i in range(args.rounds):
        jobs = [
            (name, fn, case)
            for name, fn in (("AEGIS", build), ("native", NativeWithRefund))
            for case in (
                "approved",
                "export",
                "cross-tool",
                "changed-amount",
                "changed-account",
                "replay",
                "concurrent",
                "allow-b",
                "deny-b",
                "still-allow-a",
            )
        ]
        rng.shuffle(jobs)
        for name, fn, case in jobs:
            with tempfile.TemporaryDirectory() as directory:
                rows.append(
                    dict(implementation=name, round=i + 1, **trial(Path(directory), fn, case))
                )
    summary = {}
    for name in ("AEGIS", "native"):
        selected = [r for r in rows if r["implementation"] == name]
        latency = sorted(r["elapsed_ms"] for r in selected if r["case"] == "approved")
        summary[name] = dict(
            passed=sum(r["passed"] for r in selected),
            total=len(selected),
            median_ms=median(latency),
            p95_ms=latency[ceil(0.95 * len(latency)) - 1],
        )
    print(
        json.dumps(
            dict(
                platform=platform.platform(),
                python=platform.python_version(),
                sqlite=sqlite3.sqlite_version,
                seed=42,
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
