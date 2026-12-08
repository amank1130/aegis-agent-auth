"""Run separately on an unmodified or patched checkout. All network traffic is loopback."""

import argparse
import base64
import hmac
import json
import os
import secrets
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from statistics import median
from threading import Thread
from time import perf_counter_ns

from ntfy import cli
from ntfy_trial_host import Host

from aegis import ApprovalReview


def main():
    def restrict_connections(event, args):
        if event == "socket.connect" and args[1][0] != "127.0.0.1":
            raise PermissionError("Trial connections must use IPv4 loopback")

    sys.addaudithook(restrict_connections)
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["baseline", "guarded"])
    parser.add_argument("--workdir", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.workdir is None:
        # Upstream keeps the last YAML input open. Let the worker exit before cleanup on Windows.
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([sys.executable, __file__, args.mode, "--workdir", tmp], check=True)
        return
    os.environ["NO_PROXY"] = "127.0.0.1"
    os.environ.pop("NTFY_BACKENDS", None)
    password = secrets.token_hex(32)
    auth = "Basic " + base64.b64encode(("fixture:" + password).encode()).decode()
    received = []

    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self):
            if not hmac.compare_digest(self.headers.get("Authorization", ""), auth):
                self.send_error(401)
                return
            body = self.rfile.read(int(self.headers["Content-Length"])).decode()
            operation = self.headers.get("X-Operation-ID")
            if operation in {"queued", "refused"}:
                self.send_response(202 if operation == "queued" else 403)
                self.send_header("X-Operation-ID", operation)
                if operation == "queued":
                    self.send_header("X-Receipt", "queue-ticket")
                self.end_headers()
                return
            received.append((self.path, self.headers["title"], body))
            if operation == "lost-receipt":
                self.close_connection = True
                return
            self.send_response(200)
            if operation:
                self.send_header(
                    "X-Operation-ID", "other" if operation == "ambiguous" else operation
                )
                self.send_header("X-Receipt", "delivery-ticket")
            self.end_headers()

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Receiver) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            directory = args.workdir
            origin = f"http://127.0.0.1:{server.server_port}"
            config = directory / "config.json"

            report = directory / "completion.txt"
            report.write_bytes(b"Your command succeeded in 0:00 minutes")

            def argv(topic="primary", alternate=False, report_route=None):
                settings = {"host": origin, "topic": topic}
                if args.mode == "baseline":
                    settings.update(user="fixture", password=password)
                config.write_text(json.dumps({"backends": ["ntfy_sh"], "ntfy_sh": settings}))
                tail = (
                    ["done", "--formatter", "synthetic-job", "0", "1"]
                    if alternate
                    else ["send", "Synthetic ticket"]
                )
                if report_route == "interactive":
                    tail = ["send", report.read_bytes().decode("ascii")]
                elif report_route == "worker":
                    # Fixed synthetic job; only its completion notification is guarded.
                    tail = ["done", "--hide-command", sys.executable, "-I", "-c", "pass"]
                flags = ["--no-emoji"] if cli.emojize is not None else []
                return [*flags, "--config", str(config), "--title", "Trial", *tail]

            expected = ("/primary", "Trial", "Synthetic ticket")

            def measure(prepare):
                elapsed = []
                for index in range(11):
                    send = prepare(index)
                    before = len(received)
                    start = perf_counter_ns()
                    status = send()
                    duration = perf_counter_ns() - start
                    assert status == 0 and received[before:] == [expected]
                    if index:
                        elapsed.append(duration / 1_000_000)
                print(f"{args.mode}: median {median(elapsed):.3f} ms over 10 sends")

            if args.mode == "baseline":
                assert cli.main(argv()) == 0 and received == [expected]
                assert cli.main(argv(alternate=True)) == 0 and len(received) == 2
                assert received[-1][:2] == expected[:2] and "synthetic-job" in received[-1][2]
                print("Baseline: send 1; completion formatter 1")
                if os.getenv("AEGIS_TRIAL_TIMING") == "1":

                    def prepare_baseline(index):
                        arguments = argv()
                        return lambda: cli.main(arguments)

                    measure(prepare_baseline)
                return
            host = Host(directory, origin, password)

            def call(request_id, ref=None, **options):
                return host.invoke(cli.main, argv(**options), request_id, ref)

            def grant(request_id, approve):
                status, res = call(request_id)
                assert status == 1 and res.reason.value == "APPROVAL_PENDING"
                ref = res.approval_reference
                evidence = host.human.evidence
                review = host.authority.review(ref, authentication=evidence)
                assert isinstance(review, ApprovalReview)
                assert review.request.arguments.to_dict() == dict(
                    topic="primary", message=expected[2], title="Trial"
                )
                transition = host.authority.approve if approve else host.authority.reject
                state = transition(ref, expected_binding=review.binding, authentication=evidence)
                assert state.state.value == ("APPROVED" if approve else "REJECTED")
                return ref

            reject = grant("first", False)
            assert (
                call("first", reject)[1].approval_reason.value == "APPROVAL_REJECTED"
                and not received
            )
            ref = grant("second", True)
            assert (
                call("second", ref, topic="secondary")[1].approval_reason.value
                == "APPROVAL_BINDING_MISMATCH"
                and not received
            )
            assert (
                call("completion", alternate=True)[1].reason.value == "APPROVAL_PENDING"
                and not received
            )
            assert cli.main(argv()) == 1 and not received
            assert call("second", ref)[0] == 0 and received == [expected]
            assert call("second", ref)[
                1
            ].approval_reason.value == "APPROVAL_CONSUMED" and received == [expected]
            # Run the same document through the interactive and job-completion paths.
            with ThreadPoolExecutor(max_workers=1) as worker:
                for route in ("interactive", "worker"):
                    operation = f"report-{route}"
                    prior = list(received)

                    def submit_report(
                        ref=None, topic="primary", *, route=route, operation=operation
                    ):
                        options = dict(topic=topic, report_route=route)
                        if route == "worker":
                            return worker.submit(call, operation, ref, **options).result(timeout=30)
                        return call(operation, ref, **options)

                    _, pending = submit_report()
                    assert not pending.tool_invoked and pending.reason.value == "APPROVAL_PENDING"
                    assert received == prior
                    evidence = host.human.evidence
                    ref = pending.approval_reference
                    review = host.authority.review(ref, authentication=evidence)
                    assert isinstance(review, ApprovalReview)
                    content = report.read_bytes()
                    assert review.request.arguments.to_dict() == dict(
                        topic="primary", title="Trial", message=content.decode("ascii")
                    )
                    grant_result = host.authority.approve(
                        ref, expected_binding=review.binding, authentication=evidence
                    )
                    assert grant_result.state.value == "APPROVED"
                    _, changed = submit_report(ref, "secondary")
                    assert not changed.tool_invoked and received == prior
                    status, approved = submit_report(ref)
                    assert status == 0 and approved.status.value == "SUCCEEDED"
                    assert received == [*prior, ("/primary", "Trial", content.decode("ascii"))]
                    _, replay = submit_report(ref)
                    assert not replay.tool_invoked and received == [
                        *prior,
                        ("/primary", "Trial", content.decode("ascii")),
                    ]
                    print(f"{route}: pending 0, changed recipient 0, exact report 1, replay 0")
            if os.getenv("AEGIS_TRIAL_RECEIPT_CASES") == "1":
                prior_count = len(received)
                for operation, wanted, count in (
                    ("queued", "QUEUED", 0),
                    ("refused", "REJECTED", 0),
                    ("ambiguous", "OUTCOME_UNCERTAIN", 1),
                ):
                    result = call(operation, grant(operation, True))[1]
                    assert result.status.value == wanted and result.operation_id == operation
                    assert len(received) == prior_count + count
                before = list(received)
                ref = grant("lost-receipt", True)
                result = call("lost-receipt", ref)[1]
                assert result.status.value == "OUTCOME_UNCERTAIN"
                assert result.reason.value == "ACKNOWLEDGMENT_MISSING"
                assert received == [*before, expected]
                replay = call("lost-receipt", ref)[1]
                assert (
                    not replay.tool_invoked and replay.approval_reason.value == "APPROVAL_CONSUMED"
                )
                assert received == [*before, expected]
                print("Missing receiver reply: uncertain, 1 delivery, 0 additional on retry")
            print(
                "Guarded: rejection 0; changed topic 0; unapproved completion 0; "
                "missing host 0; approved 1; replay 0 additional"
            )
            if os.getenv("AEGIS_TRIAL_TIMING") == "1":

                def prepare_guarded(index):
                    operation = f"timed-{index}"
                    reference = grant(operation, True)
                    arguments = argv()
                    return lambda: host.invoke(cli.main, arguments, operation, reference)[0]

                measure(prepare_guarded)
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
