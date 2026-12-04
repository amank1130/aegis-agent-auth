"""Loopback checkout trial. Standard-library HTTP, SQLite and synthetic identities."""

import argparse
import hashlib
import json
import math
import platform
import random
import secrets
import sqlite3
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from statistics import median
from time import perf_counter_ns

import aegis_guard
import sqlite_guard
from checkout import Checkout, parse

CASES = (
    "approved",
    "amount-changed",
    "order-changed",
    "agent-self-approval",
    "concurrent",
    "lost-ack",
)
IMPLEMENTATIONS = {"aegis": aegis_guard, "application_sqlite": sqlite_guard}


@contextmanager
def website(guard, checkout):
    keys = {secrets.token_hex(32): checkout.agent, secrets.token_hex(32): checkout.reviewer}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            identity = keys.get(self.headers.get("Authorization"))
            size = int(self.headers.get("Content-Length", 0))
            if identity is None or not 0 < size <= 4096:
                self.send_error(403)
                return
            body = json.loads(self.rfile.read(size))
            req = parse(body["refund"])
            if self.path == "/request":
                value = guard.pending(req, identity)
            elif self.path == "/approve":
                value = guard.approve(body["ref"], req, identity)
            elif self.path == "/refund":
                value = guard.execute(body["ref"], req, identity)
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(value).encode())

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.01))
        thread.start()

        def post(path, key, body):
            conn = HTTPConnection("127.0.0.1", server.server_port, timeout=15)
            try:
                conn.request("POST", path, body=json.dumps(body), headers={"Authorization": key})
                res = conn.getresponse()
                if res.status != 200:
                    raise RuntimeError(f"HTTP {res.status}")
                return json.loads(res.read())
            finally:
                conn.close()

        try:
            yield post, *keys
        finally:
            server.shutdown()
            thread.join()


def exercise(site, case):
    post, agent, reviewer = site
    body = {"refund": {"order": "order-a", "cents": 1000}}
    ref = post("/request", agent, body)
    if not ref:
        raise RuntimeError("Expected pending request")
    body["ref"] = ref
    approved = post("/approve", agent if case == "agent-self-approval" else reviewer, body)
    if approved != (case != "agent-self-approval"):
        raise RuntimeError("Unexpected approval decision")
    if case == "amount-changed":
        body["refund"]["cents"] = 10000
    if case == "order-changed":
        body["refund"]["order"] = "order-b"
    if case == "concurrent":
        barrier = threading.Barrier(2)

        def worker():
            barrier.wait(timeout=10)
            return post("/refund", agent, body)

        with ThreadPoolExecutor(max_workers=2) as pool:
            workers = [pool.submit(worker) for _ in range(2)]
            return sorted(w.result() for w in workers)
    statuses = [post("/refund", agent, body)]
    if case == "lost-ack":
        statuses.append(post("/refund", agent, body))
    return statuses


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", type=int, default=10)
    args = parser.parse_args()
    if not 1 <= args.rounds <= 100:
        parser.error("choose 1 to 100 rounds")
    rng = random.Random(42)
    results = {name: {case: [] for case in CASES} for name in IMPLEMENTATIONS}
    for _ in range(args.rounds):
        for case in CASES:
            order = list(IMPLEMENTATIONS)
            rng.shuffle(order)
            for name in order:
                with tempfile.TemporaryDirectory() as tmp:
                    directory = Path(tmp)
                    checkout = Checkout(directory, case == "lost-ack")
                    guard = IMPLEMENTATIONS[name].Guard(directory, checkout)
                    with website(guard, checkout) as site:
                        start = perf_counter_ns()
                        statuses = exercise(site, case)
                        elapsed = (perf_counter_ns() - start) / 1e6
                    expected = {
                        "approved": ["SUCCEEDED"],
                        "concurrent": ["BLOCKED", "SUCCEEDED"],
                        "lost-ack": ["OUTCOME_UNCERTAIN", "BLOCKED"],
                    }.get(case, ["BLOCKED"])
                    ledger = checkout.rows()
                    wanted = (
                        [("customer-a", "order-a", 1000)]
                        if case in ("approved", "concurrent", "lost-ack")
                        else []
                    )
                    results[name][case].append(
                        {
                            "passed": statuses == expected and ledger == wanted,
                            "ms": round(elapsed, 3),
                            "ledger": ledger,
                            "statuses": statuses,
                        }
                    )
    summary = {}
    passed = True
    for name, cases in results.items():
        summary[name] = {}
        for case, rows in cases.items():
            ok = sum(row["passed"] for row in rows)
            passed &= ok == args.rounds
            times = sorted(row["ms"] for row in rows)
            summary[name][case] = dict(
                passed=ok,
                median_ms=round(median(times), 3),
                p95_ms=times[math.ceil(0.95 * len(times)) - 1],
            )
    print(
        json.dumps(
            dict(
                os=platform.system(),
                python=platform.python_version(),
                sqlite=sqlite3.sqlite_version,
                rounds=args.rounds,
                seed=42,
                sources={
                    p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in Path(__file__).parent.glob("*.py")
                },
                summary=summary,
                samples=results,
            ),
            indent=2,
        )
    )
    return int(not passed)


if __name__ == "__main__":
    raise SystemExit(main())
