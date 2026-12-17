"""Local signed SQLite capacity and contention trials. Requires Node.js."""

import argparse
import json
import math
import threading
import time
import tracemalloc
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from unittest.mock import patch

from aegis import _checkpoint
from aegis.models import AuthorizationContext
from aegis.signed_delivery import CheckpointError, SignedInbox
from tests.unit.test_signed_delivery import Code, RecoveryState, SignedTests, seed

MIB = 1024 * 1024


def worker(case, limit):
    return SignedInbox(
        case.path,
        case.target,
        frozenset([case.a]),
        case.r,
        case.signer(case.r),
        case.verify,
        checkpoint=case.root / "witness.db",
        checkpoint_max_bytes=limit,
    )


def retained(box):
    return sum(len(data) for data, _ in box._blocks._blocks)


def capacity(case):
    raw = case.req.model_dump(mode="json")
    raw["arguments"] = {"synthetic": ["x" * 4000] * 7}
    original = case.req
    case.req = AuthorizationContext.model_validate(raw)
    seed(case, 5000)
    case.req = original
    size = case.path.stat().st_size
    case.assertGreater(size, 128 * MIB)
    limit = 192 * MIB
    case.box.enroll_checkpoint(case.root / "witness.db")
    with case.assertRaises(CheckpointError):
        case.box.set_incremental_checkpoint(enabled=True)
    box = worker(case, limit)
    box.set_incremental_checkpoint(enabled=True)
    with case.assertRaises(CheckpointError):
        case.protected()
    started = time.perf_counter()
    result = box.accept(original, case.issuer.issue(original))
    accepted = time.perf_counter()
    case.assertEqual(result.code, Code.CONFIRMED)
    case.assertEqual(box.probe(original).receipt, result.receipt)
    probed = time.perf_counter()
    cold = worker(case, limit)
    case.assertEqual(cold.recover(original).receipt, result.receipt)
    case.assertEqual(
        cold.accept(original, case.issuer.issue(original)).code, Code.ALREADY_CONFIRMED
    )
    case.assertEqual(case.count(), 5001)
    case.assertLessEqual(retained(box), 4 * MIB)
    with closing(box._connect()) as db, db:
        db.execute("UPDATE signed_deliveries SET sig=zeroblob(64) WHERE op='seed-4999'")
    with case.assertRaises(CheckpointError):
        box.probe(original)
    return dict(
        bytes=size,
        retained_bytes=retained(box),
        accept_s=accepted - started,
        probe_s=probed - accepted,
        tamper_blocked=True,
    )


def memory(case):
    raw = case.req.model_dump(mode="json")
    raw["arguments"] = {"synthetic": ["x" * 4000] * 7}
    case.req = AuthorizationContext.model_validate(raw)
    seed(case, 2000)
    case.incremental()
    size = case.path.stat().st_size
    measurements = {}
    for label, blocks in (("full", size // 65536 + 1), ("bounded", _checkpoint._CACHED_BLOCKS)):
        with patch.object(_checkpoint, "_CACHED_BLOCKS", blocks):
            tracemalloc.start()
            try:
                box = worker(case, 128 * MIB)
                case.assertEqual(box.probe(case.req), RecoveryState.NOT_FOUND)
                current, peak = tracemalloc.get_traced_memory()
                measurements[label] = dict(current=current, peak=peak, retained=retained(box))
                del box
            finally:
                tracemalloc.stop()
    case.assertLessEqual(measurements["bounded"]["retained"], 4 * MIB)
    case.assertLess(measurements["bounded"]["peak"], measurements["full"]["peak"])
    return dict(bytes=size, measurements=measurements)


def contention(case, seconds, independent=False):
    seed(case, 1000)
    case.incremental()
    boxes = [worker(case, 128 * MIB) for _ in range(4)]
    barrier = threading.Barrier(len(boxes), timeout=15)

    def submit(box, req, proof):
        barrier.wait()
        return box.accept(req, proof)

    latencies = []
    busy = 0
    with ThreadPoolExecutor(len(boxes)) as pool:
        started = time.perf_counter()
        while time.perf_counter() - started < seconds:
            tick = time.perf_counter()
            requests = [
                case.req.model_copy(update={"request_id": f"race-{len(latencies)}-{i}"})
                for i in range(4 if independent else 1)
            ]
            permits = [case.issuer.issue(req) for req in requests]
            futures = [
                pool.submit(submit, box, requests[i % len(requests)], permits[i % len(requests)])
                for i, box in enumerate(boxes)
            ]
            # Simulate a lost acknowledgement by recovering before using the replies.
            while True:
                recovered = case.box.probe(requests[0])
                if not isinstance(recovered, RecoveryState):
                    break
                if recovered == RecoveryState.BUSY:
                    busy += 1
                if time.perf_counter() - tick > 15:
                    raise TimeoutError("Receipt unavailable")
                time.sleep(0.01)
            case.assertEqual(recovered.code, Code.ALREADY_CONFIRMED)
            results = [f.result(timeout=15) for f in futures]
            if independent:
                for req, result in zip(requests, results, strict=True):
                    case.assertEqual(result.code, Code.CONFIRMED)
                    case.assertEqual(case.box.probe(req).receipt, result.receipt)
                case.assertEqual(results[0].receipt, recovered.receipt)
            else:
                case.assertCountEqual(
                    [r.code for r in results], [Code.CONFIRMED] + [Code.ALREADY_CONFIRMED] * 3
                )
                for result in results:
                    case.assertEqual(result.receipt, recovered.receipt)
            latencies.append(time.perf_counter() - tick)
    elapsed = time.perf_counter() - started
    rounds = len(latencies)
    count = rounds * (4 if independent else 1)
    case.assertEqual(case.count(), 1000 + count)
    p95 = sorted(latencies)[math.ceil(0.95 * rounds) - 1]
    return dict(
        seconds=elapsed,
        operations=count,
        submissions=rounds * 4,
        busy_probes=busy,
        ops_per_second=count / elapsed,
        p95_seconds=p95,
        targets_met=count / elapsed >= 2 and p95 < 3,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("trial", choices=["capacity", "memory", "contention", "independent"])
    parser.add_argument("--seconds", type=int, default=60)
    args = parser.parse_args()
    if args.seconds < 1:
        parser.error("Duration must be positive")
    SignedTests.setUpClass()
    fixture = SignedTests()
    try:
        fixture.setUp()
        if args.trial == "capacity":
            report = capacity(fixture)
        elif args.trial == "memory":
            report = memory(fixture)
        else:
            report = contention(fixture, args.seconds, args.trial == "independent")
        print(json.dumps(report))
        if not report.get("targets_met", True):
            raise SystemExit(1)
    finally:
        fixture.doCleanups()
        SignedTests.doClassCleanups()
