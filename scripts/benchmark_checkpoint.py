"""Run from the checkout with python -m scripts.benchmark_checkpoint (Node required)."""

import json
import platform
import sqlite3
import statistics
import time
from contextlib import closing

from aegis.signed_delivery import SignedReceipt
from tests.unit.test_signed_delivery import Code, SignedTests


def seed(case, size):
    # Bulk-load real signed rows outside the timed region, before enrollment.
    def rows():
        for index in range(size):
            req = case.req.model_copy(update={"request_id": f"seed-{index}"})
            op, body, digest = case.target.snapshot(req)
            ref = f"{index:064x}"
            message = SignedReceipt(case.r, ref, b"").message(digest)
            yield case.target.receiver, op, body, digest, case.r, ref, case.signer(case.r)(message)

    with closing(sqlite3.connect(case.path)) as db, db:
        db.executemany("INSERT INTO signed_deliveries VALUES (?,?,?,?,?,?,?)", rows())


def measure(size, protected, samples=21):
    case = SignedTests()
    try:
        case.setUp()
        seed(case, size)
        if protected:
            case.box.enroll_checkpoint(case.root / "witness.db")
        writes, reads = [], []
        for index in range(samples + 2):
            req = case.req.model_copy(update={"request_id": f"measure-{index}"})
            permit = case.issuer.issue(req)
            start = time.perf_counter_ns()
            delivery = case.box.accept(req, permit)
            middle = time.perf_counter_ns()
            stored = case.box.probe(req)
            end = time.perf_counter_ns()
            case.assertEqual(delivery.code, Code.CONFIRMED)
            case.assertEqual(stored.code, Code.ALREADY_CONFIRMED)
            case.assertEqual(stored.receipt, delivery.receipt)
            if index >= 2:
                writes.append((middle - start) / 1e6)
                reads.append((end - middle) / 1e6)
        case.assertEqual(case.count(), size + samples + 2)
        return {
            "seed_rows": size,
            "protected": protected,
            "samples": samples,
            "accept_ms": round(statistics.median(writes), 3),
            "probe_ms": round(statistics.median(reads), 3),
        }
    finally:
        case.doCleanups()


if __name__ == "__main__":
    print(platform.system(), platform.python_version(), sqlite3.sqlite_version)
    SignedTests.setUpClass()
    try:
        for size in (0, 100, 1000, 10000):
            for protected in (False, True):
                print(json.dumps(measure(size, protected)), flush=True)
    finally:
        SignedTests.doClassCleanups()
