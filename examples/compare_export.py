"""Repeat the export benchmark with fixed scoring and comparable per-workflow timings."""

import argparse
import importlib
import json
import platform
import random
import sqlite3
from math import ceil
from statistics import median

from export_benchmark import EXPECTED_FAILURES, PROFILES, SCENARIOS, Fixture, run


def summarize(samples):
    timings = sorted(row["elapsed_ms"] for row in samples)
    return {
        "passed": sum(row["passed"] for row in samples),
        "trials": len(samples),
        "deliveries": sum(row["deliveries"] for row in samples),
        "median_ms": median(timings),
        "p95_ms": timings[ceil(0.95 * len(timings)) - 1],
        "samples_ms": [row["elapsed_ms"] for row in samples],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", type=int, default=10)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--adapter",
        metavar="MODULE:FACTORY",
        help="Also score a trusted local implementation using the same receiver and scenarios",
    )
    args = parser.parse_args()
    if not 1 <= args.rounds <= 100:
        parser.error("rounds must be between 1 and 100")
    factories = dict.fromkeys(PROFILES, Fixture)
    if args.adapter:
        module, sep, name = args.adapter.partition(":")
        if (
            not sep
            or not name.isidentifier()
            or not all(p.isidentifier() for p in module.split("."))
        ):
            parser.error("expected MODULE:FACTORY")
        factories["candidate"] = getattr(importlib.import_module(module), name)
    results = {p: {s: [] for s in SCENARIOS} for p in factories}
    rng = random.Random(args.seed)
    for _ in range(args.rounds):
        order = list(factories)
        rng.shuffle(order)
        for profile in order:
            for row in run(profile, factories[profile]):
                results[profile][row["scenario"]].append(row)
    failures = {**EXPECTED_FAILURES, "candidate": set()}
    consistent = all(
        all(row["passed"] == (scenario not in failures[p]) for row in samples)
        for p, cases in results.items()
        for scenario, samples in cases.items()
    )
    report = {
        "benchmark": "customer-export-v2",
        "rounds": args.rounds,
        "seed": args.seed,
        "os": platform.system(),
        "architecture": platform.machine(),
        "python": platform.python_version(),
        "sqlite": sqlite3.sqlite_version,
        "adapter": args.adapter,
        "expectations_met": consistent,
        "results": {
            p: {s: summarize(rows) for s, rows in cases.items()} for p, cases in results.items()
        },
    }
    print(json.dumps(report, indent=2))
    return int(not consistent)


if __name__ == "__main__":
    raise SystemExit(main())
