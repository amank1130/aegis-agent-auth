"""Measure SQLite commit time for a synthetic approval consumption and admission."""

import json
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path
from statistics import median
from time import perf_counter_ns


def main():
    samples = []
    with tempfile.TemporaryDirectory() as directory:
        with closing(sqlite3.connect(Path(directory) / "admission.sqlite3")) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE grants(id INTEGER PRIMARY KEY, spent INTEGER)")
            db.execute("CREATE TABLE admission(id INTEGER PRIMARY KEY)")
            db.executemany("INSERT INTO grants VALUES(?,0)", ((i,) for i in range(100)))
            db.commit()
            for i in range(100):
                with db:
                    updated = db.execute("UPDATE grants SET spent=1 WHERE id=? AND spent=0", (i,))
                    if updated.rowcount != 1:
                        raise RuntimeError("Unexpected grant state")
                    db.execute("INSERT INTO admission VALUES(?)", (i,))
                    start = perf_counter_ns()
                    db.commit()
                    samples.append(round((perf_counter_ns() - start) / 1e6, 3))
            if db.execute("SELECT COUNT(*) FROM admission").fetchone() != (100,):
                raise RuntimeError("Incomplete admission ledger")
    print(
        json.dumps(
            dict(
                sqlite=sqlite3.sqlite_version,
                synchronous="FULL",
                samples_ms=samples,
                median_ms=median(samples),
                p95_ms=sorted(samples)[94],
            ),
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
