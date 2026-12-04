"""Multi-channel monetary invariant and real process-restart benchmark."""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

from checkout import Refund
from purchase_ledger import PurchaseLedger
from run import IMPLEMENTATIONS, website


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def setup(directory, name, agent, lose_ack):
    guard_dir = directory / agent
    guard_dir.mkdir(exist_ok=True)
    ledger = PurchaseLedger(directory, lose_ack)
    return ledger, IMPLEMENTATIONS[name].Guard(guard_dir, ledger, agent_id=agent)


def phase(directory, name, restart):
    api, guard = setup(directory, name, "api-agent", not restart)
    with website(guard, api) as (post, agent, human):

        def prepare(req):
            body = {"refund": req.body()}
            body["ref"] = post("/request", agent, body)
            require(
                isinstance(body["ref"], str) and post("/approve", human, body) is True,
                "API approval failed",
            )
            return body

        if restart:
            before = api.snapshot()
            [(key, order, cents)] = before["postings"]
            req = Refund(order, cents, key)
            require(api.lookup(req) is not None, "Missing committed posting after restart")
            require(api.lookup(Refund(order, cents + 1, key)) is None, "Wrong posting matched")
            require(api.snapshot() == before, "Reconciliation changed ledger")
            retry = post("/refund", agent, prepare(req))
            changed = post("/refund", agent, prepare(Refund(order, 1000, key)))
            require(
                (retry, changed) == ("ALREADY_POSTED", "OPERATION_CONFLICT"),
                "Retry invariant failed",
            )
            require(api.snapshot() == before, "Retry changed ledger")
            return dict(pid=os.getpid(), retry=retry, changed_payload=changed, ledger=before)
        worker, second = setup(directory, name, "worker-agent", True)
        req = Refund("order-a", 6000, "worker-refund")
        api_body = prepare(Refund("order-a", 6000, "api-refund"))
        ref = second.pending(req, worker.agent)
        require(
            ref and ref != api_body["ref"] and second.approve(ref, req, worker.reviewer),
            "Worker approval failed",
        )
        barrier = Barrier(2)

        def background():
            barrier.wait(timeout=10)
            return second.execute(ref, req, worker.agent)

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(background)
            barrier.wait(timeout=10)
            normal = post("/refund", agent, api_body)
            other = future.result()
        require(
            sorted([normal, other]) == ["OUTCOME_UNCERTAIN", "REFUND_LIMIT"],
            "Race invariant failed",
        )
        winner = "api-refund" if normal == "OUTCOME_UNCERTAIN" else "worker-refund"
        state = api.snapshot()
        require(
            state
            == dict(
                balances={"order-a": 4000, "order-b": 10000}, postings=[(winner, "order-a", 6000)]
            ),
            "Wrong ledger",
        )
        return dict(pid=os.getpid(), api=normal, worker=other, ledger=state)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", type=int, default=10)
    parser.add_argument("--phase", choices=["race", "restart"], help=argparse.SUPPRESS)
    parser.add_argument("--directory", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--guard", choices=IMPLEMENTATIONS, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.phase:
        print(json.dumps(phase(args.directory, args.guard, args.phase == "restart")))
        return
    if not 1 <= args.rounds <= 100:
        parser.error("rounds must be 1 to 100")
    results = {name: [] for name in IMPLEMENTATIONS}
    for _ in range(args.rounds):
        for name in IMPLEMENTATIONS:
            with tempfile.TemporaryDirectory() as tmp:
                row = {}
                for stage in ("race", "restart"):
                    output = subprocess.check_output(
                        [
                            sys.executable,
                            __file__,
                            "--phase",
                            stage,
                            "--directory",
                            tmp,
                            "--guard",
                            name,
                        ],
                        text=True,
                    )
                    row[stage] = json.loads(output)
                require(row["race"]["ledger"] == row["restart"]["ledger"], "Restart changed ledger")
                results[name].append(row)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
