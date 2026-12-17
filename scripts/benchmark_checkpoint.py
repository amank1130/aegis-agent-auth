"""Run from the checkout with python -m scripts.benchmark_checkpoint (Node required)."""

import argparse
import json
import platform
import sqlite3
import statistics
import time
from contextlib import closing
from unittest.mock import patch

from aegis import _checkpoint
from tests.unit.test_signed_delivery import Code, SignedTests, reference_digest, seed


def measure(size, protected, samples=21, compare=False):
    case = SignedTests()
    try:
        case.setUp()
        seed(case, size)
        if protected:
            case.box.enroll_checkpoint(case.root / "witness.db")
        variants = {"current": _checkpoint._digest}
        if compare:
            variants["original"] = reference_digest
        timings = {name: ([], []) for name in variants}
        for index in range(samples + 2):
            order = list(variants) if index % 2 else list(reversed(variants))
            for name in order:
                writes, reads = timings[name]
                with patch.object(_checkpoint, "_digest", variants[name]):
                    req = case.req.model_copy(update={"request_id": f"measure-{index}-{name}"})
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
        case.assertEqual(case.count(), size + (samples + 2) * len(variants))
        for name, (writes, reads) in timings.items():
            yield {
                "seed_rows": size,
                "protected": protected,
                "implementation": name,
                "samples": samples,
                "accept_ms": round(statistics.median(writes), 3),
                "probe_ms": round(statistics.median(reads), 3),
            }
    finally:
        case.doCleanups()


def compare_incremental(size, samples):
    """Alternate independently enrolled copies of one signed fixture."""
    case = SignedTests()
    try:
        case.setUp()
        seed(case, size)
        boxes = {"phase12": case.box, "incremental": case.snapshot("copy.db")}
        for name, box in boxes.items():
            box.enroll_checkpoint(case.root / f"{name}.db")
        boxes["incremental"].set_incremental_checkpoint(enabled=True)
        timings = {name: ([], []) for name in boxes}
        for index in range(samples + 2):
            req = case.req.model_copy(update={"request_id": f"measure-{index}"})
            order = list(boxes) if index % 2 else list(reversed(boxes))
            for name in order:
                box = boxes[name]
                permit = case.issuer.issue(req)
                start = time.perf_counter_ns()
                delivery = box.accept(req, permit)
                middle = time.perf_counter_ns()
                stored = box.probe(req)
                end = time.perf_counter_ns()
                case.assertEqual(delivery.code, Code.CONFIRMED)
                case.assertEqual(stored.code, Code.ALREADY_CONFIRMED)
                case.assertEqual(stored.receipt, delivery.receipt)
                if index >= 2:
                    writes, reads = timings[name]
                    writes.append((middle - start) / 1e6)
                    reads.append((end - middle) / 1e6)
        for name, (writes, reads) in timings.items():
            with closing(boxes[name]._connect()) as db:
                count = db.execute("SELECT count(*) FROM signed_deliveries").fetchone()[0]
                case.assertEqual(count, size + samples + 2)
            print(
                json.dumps(
                    dict(
                        seed_rows=size,
                        implementation=name,
                        samples=samples,
                        accept_ms=round(statistics.median(writes), 3),
                        probe_ms=round(statistics.median(reads), 3),
                    )
                ),
                flush=True,
            )
    finally:
        case.doCleanups()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--sizes", type=int, nargs="+", default=[0, 100, 1000, 10000])
    parser.add_argument("--samples", type=int, default=21)
    parser.add_argument("--protected-only", action="store_true")
    parser.add_argument("--compare-v1", action="store_true")
    parser.add_argument("--compare-incremental", action="store_true")
    args = parser.parse_args()
    if args.samples < 1 or min(args.sizes) < 0:
        parser.error("Use positive samples and nonnegative sizes")
    print(platform.system(), platform.python_version(), sqlite3.sqlite_version)
    SignedTests.setUpClass()
    try:
        for size in args.sizes:
            if args.compare_incremental:
                compare_incremental(size, args.samples)
                continue
            for protected in (True,) if args.protected_only or args.compare_v1 else (False, True):
                for result in measure(size, protected, args.samples, args.compare_v1):
                    print(json.dumps(result), flush=True)
    finally:
        SignedTests.doClassCleanups()
