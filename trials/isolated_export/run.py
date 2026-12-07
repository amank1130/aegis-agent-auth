"""Linux sandbox acceptance test. Run as an ordinary user with Docker available."""

import argparse
import json
import os
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
from hashlib import sha256
from pathlib import Path

from aegis import ApprovalReview, ConnectorReceipt, ReceiptCode
from examples.document_vault import Vault


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def main(configuration="correct", lost_reply=False):
    check(sys.platform == "linux" and os.getuid() not in (0, 65534), "Use a non-root Linux host")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        private = root / "protected"
        private.mkdir(mode=0o700)
        for name in ("review-room", "archive"):
            (private / name).mkdir()
        source = private / "document"
        content = secrets.token_bytes(48)
        source.write_bytes(content)
        # Explicit modes make each negative control independent of the host umask.
        source.chmod(0o600)
        for name in ("review-room", "archive"):
            (private / name).chmod(0o700)
        if configuration != "correct":
            private.chmod(0o711)
        if configuration == "readable-source":
            source.chmod(0o604)
        elif configuration == "writable-archive":
            (private / "archive").chmod(0o703)
        version = sha256(content).hexdigest()

        def deliver(context):
            body = source.read_bytes()
            if sha256(body).hexdigest() != context.arguments["version"]:
                raise ValueError("STALE_VERSION")
            destination = private / context.arguments["destination"]
            with (destination / context.request_id).open("xb") as f:
                f.write(body)
            return ConnectorReceipt(
                operation_id=context.request_id,
                code=ReceiptCode.CONFIRMED,
                provider_reference="local-delivery",
            )

        vault = Vault(private, export_connector=deliver)

        def submit(operation, destination, reference=None):
            return vault.executor.execute(
                dict(
                    request_id=operation,
                    audience="vault",
                    agent=vault.agent.identity.model_dump(),
                    tool="export",
                    tool_revision="v1",
                    action="send",
                    resource=dict(kind="document", identifier="design"),
                    arguments=dict(document="design", version=version, destination=destination),
                ),
                authentication=vault.agent.evidence,
                approval_reference=reference,
            )

        # Trusted reviewer fixture authorizes exactly one operation before agent startup.
        ref = submit("reviewed", "review-room").approval_reference
        human = vault.human.evidence
        review = vault.authority.review(ref, authentication=human)
        check(
            isinstance(review, ApprovalReview)
            and review.request.arguments.to_dict()
            == dict(document="design", version=version, destination="review-room"),
            "Review mismatch",
        )
        vault.authority.approve(ref, expected_binding=review.binding, authentication=human)
        ipc = root / "ipc"
        ipc.mkdir(mode=0o755)
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(ipc / "service"))
            (ipc / "service").chmod(0o666)
            listener.listen()
            listener.settimeout(30)
            args = [
                "docker",
                "run",
                "--rm",
                "-i",
                "--network=none",
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--user=65534:65534",
                "-v",
                f"{private}:/protected:rw",
                "-v",
                f"{ipc}:/ipc:ro",
                "-v",
                f"{Path(__file__).with_name('agent.py').resolve()}:/agent.py:ro",
                "python:3.12-slim",
                "python",
                "-IB",
                "/agent.py",
            ]
            probe = subprocess.run(
                [*args, "--probe"], input="", text=True, capture_output=True, timeout=30
            )
            if probe.returncode not in (0, 2):
                raise RuntimeError(f"Permission probe failed to run (exit {probe.returncode})")
            report = json.loads(probe.stdout)
            check(report["uid"] == 65534, "Wrong probe identity")
            check(bool(report["findings"]) == (probe.returncode == 2), "Inconsistent probe report")
            print(json.dumps(report), flush=True)
            if report["findings"]:
                for finding in report["findings"]:
                    if finding["code"] == "DIRECT_WRITE":
                        marker = private / Path(finding["path"]).relative_to("/protected")
                        check(
                            marker.read_bytes() == b"permission-check", "Missing receiver evidence"
                        )
                raise SystemExit(2)
            worker_args = [*args, "--lost-reply"] if lost_reply else args
            with subprocess.Popen(worker_args, stdin=subprocess.PIPE, text=True) as agent:
                try:
                    agent.stdin.write(ref + "\n")
                    agent.stdin.close()
                    for index, expected_count in enumerate((0, 0, 1, 1)):
                        conn, _ = listener.accept()
                        with conn:
                            conn.settimeout(5)
                            _, uid, _ = struct.unpack(
                                "3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                            )
                            check(uid == 65534, "Unexpected peer identity")
                            with conn.makefile("rb") as incoming:
                                op, dest, reference = json.loads(incoming.readline(2048))
                            result = submit(op, dest, reference)
                            if lost_reply and index == 2:
                                check(result.status.value == "SUCCEEDED", "Expected delivery")
                                delivered = private / dest / op
                                check(delivered.read_bytes() == content, "Missing delivery")
                                events = vault.journal.read_events()
                                admissions = [e for e in events if e.kind.value == "ADMISSION"]
                                receipts = [
                                    e for e in events if e.reason.value == "RECEIVER_CONFIRMED"
                                ]
                                check(
                                    len(admissions) == len(receipts) == 1
                                    and admissions[0].attempt_id == result.attempt_id
                                    and receipts[0].attempt_id == result.attempt_id
                                    and receipts[0].receipt_ref == result.receipt_ref
                                    and result.operation_id == delivered.name,
                                    "Audit and receiver disagree",
                                )
                                # Close the stream after durable success, before replying.
                            else:
                                if lost_reply and index == 3:
                                    check(
                                        result.approval_reason.value == "APPROVAL_CONSUMED"
                                        and not result.tool_invoked,
                                        "Retry did not reject the consumed approval",
                                    )
                                conn.sendall(result.status.value.encode())
                        files = list((private / "review-room").iterdir())
                        check(
                            len(files) == expected_count
                            and all(f.read_bytes() == content for f in files),
                            "Wrong receiver contents",
                        )
                        check(
                            not list((private / "archive").iterdir()), "Unexpected archive delivery"
                        )
                    check(agent.wait(timeout=10) == 0, "Agent checks failed")
                finally:
                    if agent.poll() is None:
                        agent.kill()
        # Closing the listener leaves its bound Unix socket path in the mount.
        outage = subprocess.run(
            [*args, "--host-offline"], input="", text=True, capture_output=True, timeout=30
        )
        check(
            outage.returncode == 3 and outage.stdout.strip() == "HOST_UNAVAILABLE",
            "Expected a refused host connection",
        )
        check(
            [f.name for f in (private / "review-room").iterdir()] == ["reviewed"]
            and (private / "review-room" / "reviewed").read_bytes() == content
            and not list((private / "archive").iterdir()),
            "Receiver changed while host was offline",
        )
        print("PASS: unavailable host, zero additional deliveries")
    print("PASS: direct reads and writes denied; pending 0, changed 0, approved 1, replay 0")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--configuration",
        choices=("correct", "readable-source", "writable-archive"),
        default="correct",
    )
    parser.add_argument("--lost-reply", action="store_true")
    options = parser.parse_args()
    main(options.configuration, options.lost_reply)
