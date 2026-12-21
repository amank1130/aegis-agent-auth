"""Four local producers against one signed SQLite inbox larger than 128 MiB."""

import argparse
import json
import math
import sqlite3
import statistics
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from unittest.mock import patch

from aegis import _checkpoint
from aegis.models import AuthorizationContext
from scripts.benchmark_capacity import MIB, worker
from tests.unit.test_signed_delivery import Code, SignedTests, seed


class Profile:
    """Record the two full image checks per batch without logging payloads."""

    def __init__(self):
        self.scans = []
        self.images = []
        self.signatures = []

    def measure(self, box, items):
        digest = _checkpoint.BlockCache.digest
        connect = sqlite3.connect
        path = box._path.as_uri() + "?mode=rw"
        profile = self

        class TimedConnection(sqlite3.Connection):
            def serialize(self):
                start = time.perf_counter()
                image = super().serialize()
                profile.images.append(time.perf_counter() - start)
                return image

        def scan(cache, db):
            start = time.perf_counter()
            result = digest(cache, db)
            profile.scans.append(time.perf_counter() - start)
            return result

        def timed_connect():
            return connect(path, uri=True, factory=TimedConnection)

        def timed(callback):
            def wrapped(*args):
                start = time.perf_counter()
                result = callback(*args)
                profile.signatures.append(time.perf_counter() - start)
                return result

            return wrapped

        with (
            patch.object(box, "_connect", timed_connect),
            patch.object(box, "_sign", timed(box._sign)),
            patch.object(box, "_verify", timed(box._verify)),
            patch.object(_checkpoint.BlockCache, "digest", scan),
        ):
            return box.accept_batch(items)


def trial(case, boxes, seconds, mode, shared, profile=False, run_id=0):
    receipts = {}
    latencies = []
    stages = []
    busy = missing = rounds = 0
    started = time.perf_counter()
    with ThreadPoolExecutor(4) as pool:
        while time.perf_counter() - started < seconds:
            tick = time.perf_counter()
            cpu = time.process_time()
            trace = Profile()
            prefix = f"load-{mode}-{int(shared)}-{run_id}-{rounds}"
            requests = [
                case.req.model_copy(update={"request_id": f"{prefix}-{0 if shared else i}"})
                for i in range(4)
            ]
            items = [(req, case.issuer.issue(req)) for req in requests]
            prepared = time.perf_counter() - tick
            replies = []
            barrier = threading.Barrier(4, timeout=30)

            def submit(i, items=items, replies=replies, barrier=barrier, tick=tick, trace=trace):
                leader = barrier.wait()
                try:
                    if mode == "batch":
                        if leader == 0:
                            if profile:
                                replies.extend(trace.measure(boxes[0], tuple(items)))
                            else:
                                replies.extend(boxes[0].accept_batch(tuple(items)))
                        barrier.wait()
                        result = replies[i]
                    else:
                        result = boxes[i].accept(*items[i])
                except sqlite3.OperationalError as exc:
                    if mode != "single" or exc.sqlite_errorcode != sqlite3.SQLITE_BUSY:
                        raise
                    result = None
                return result, time.perf_counter() - tick

            confirmations = set()
            for req, (result, elapsed) in zip(requests, pool.map(submit, range(4)), strict=True):
                latencies.append(elapsed)
                if result is None:
                    busy += 1
                    continue
                case.assertIn(result.code, (Code.CONFIRMED, Code.ALREADY_CONFIRMED))
                if result.code == Code.CONFIRMED:
                    case.assertNotIn(req.request_id, confirmations)
                    confirmations.add(req.request_id)
                case.assertTrue(
                    result.receipt.verifies(case.target, req, frozenset([case.r]), case.verify)
                )
                previous = receipts.setdefault(req.request_id, result.receipt)
                case.assertEqual(previous, result.receipt)
            missing += len({r.request_id for r in requests} - confirmations)
            if profile:
                case.assertEqual((len(trace.scans), len(trace.images)), (2, 2))
                response = max(latencies[-4:])
                signatures = sum(trace.signatures)
                stages.append(
                    dict(
                        response=response,
                        preparation=prepared,
                        receiver_signatures=signatures,
                        serialize=sum(trace.images),
                        hash_and_checks=sum(trace.scans) - sum(trace.images),
                        other=response - prepared - signatures - sum(trace.scans),
                        python_process_cpu=time.process_time() - cpu,
                    )
                )
            rounds += 1
    duration = time.perf_counter() - started
    with closing(boxes[0]._connect()) as db:
        stored = dict(
            db.execute(
                "SELECT op,ref FROM signed_deliveries WHERE op GLOB ?",
                (f"load-{mode}-{int(shared)}-{run_id}-*",),
            )
        )
    case.assertEqual(stored, {op: receipt.reference for op, receipt in receipts.items()})
    if requests[0].request_id in receipts:
        case.assertEqual(boxes[0].probe(requests[0]).receipt, receipts[requests[0].request_id])
    p95 = sorted(latencies)[math.ceil(0.95 * len(latencies)) - 1]
    rate = len(stored) / duration
    if profile:
        print(
            json.dumps(
                dict(
                    rounds=rounds,
                    median={
                        key: statistics.median(row[key] for row in stages) for key in stages[0]
                    },
                    slowest=max(stages, key=lambda row: row["response"]),
                )
            ),
            flush=True,
        )
    return dict(
        mode=mode,
        shared_id=shared,
        seconds=duration,
        submissions=len(latencies),
        operations=len(stored),
        busy=busy,
        missing=missing,
        p95=p95,
        ops_per_second=rate,
        targets_met=not busy and not missing and p95 < 5 and (shared or rate >= 0.8),
    )


def cpu_load(stop, ready):
    """Use one local worker for the duration of the controlled load trial."""
    data = bytes(1024 * 1024)
    count = 0
    while not stop.is_set():
        zlib.crc32(data)
        count += 1
        if count == 1:
            ready.set()
    return count


def run(case, seconds, mode, page_kib, profile=False, stability=False):
    # Test alternate page layouts only on the disposable empty fixture,
    # before either enrollment or signing. Never rewrite an enrolled image.
    with closing(case.box._connect()) as db:
        if page_kib == 32:
            db.execute("PRAGMA page_size=32768")
            db.execute("VACUUM")
        page_size = db.execute("PRAGMA page_size").fetchone()[0]
        case.assertEqual(page_size, page_kib * 1024)
    original = case.req
    raw = original.model_dump(mode="json")
    raw["arguments"] = {"synthetic": ["x" * 4000] * 7}
    case.req = AuthorizationContext.model_validate(raw)
    seed(case, 5000)
    case.req = original
    size = case.path.stat().st_size
    case.assertGreater(size, 128 * MIB)
    case.box.enroll_checkpoint(case.root / "witness.db")
    boxes = [worker(case, 192 * MIB) for _ in range(4)]
    boxes[0].set_incremental_checkpoint(enabled=True)
    print(json.dumps({"bytes": size, "page_size": page_size}), flush=True)
    passed = True
    total = 5000
    for run_id, loaded in enumerate((False, True, False) if stability else (False,)):
        stop, ready = threading.Event(), threading.Event()
        with ThreadPoolExecutor(1) as pool:
            load = pool.submit(cpu_load, stop, ready) if loaded else None
            try:
                if load is not None:
                    case.assertTrue(ready.wait(10))
                for shared in (True, False) if loaded else (False, True):
                    report = trial(case, boxes, seconds, mode, shared, profile, run_id)
                    total += report["operations"]
                    case.assertEqual(case.count(), total)
                    report.update(run_id=run_id, cpu_load=loaded)
                    print(json.dumps(report), flush=True)
                    passed &= report["targets_met"]
            finally:
                stop.set()
                if load is not None:
                    case.assertGreater(load.result(timeout=10), 1)
    return passed


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["single", "batch"])
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--page-kib", type=int, choices=(4, 32), default=4)
    parser.add_argument("--profile", action="store_true")
    parser.add_argument("--stability", action="store_true")
    args = parser.parse_args()
    if args.profile and args.mode != "batch":
        parser.error("Profiling requires batch mode")
    if args.stability and (args.mode != "batch" or args.seconds < 60):
        parser.error("Stability requires batches and at least 60 seconds per trial")
    if args.seconds < 1:
        parser.error("Expected positive duration")
    SignedTests.setUpClass()
    fixture = SignedTests()
    try:
        fixture.setUp()
        if not run(fixture, args.seconds, args.mode, args.page_kib, args.profile, args.stability):
            raise SystemExit(1)
    finally:
        fixture.doCleanups()
        SignedTests.doClassCleanups()
