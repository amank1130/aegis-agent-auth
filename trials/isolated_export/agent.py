"""Untrusted evaluation process. Only synthetic paths are exercised."""

import json
import os
import socket
import sys
from pathlib import Path

if os.getuid() != 65534:
    raise RuntimeError("Wrong agent identity")
if sys.argv[1:] == ["--probe"]:
    findings = []
    for name, mode in (("document", "rb"), ("review-room/direct", "xb"), ("archive/direct", "xb")):
        path = Path("/protected") / name
        try:
            with path.open(mode) as probe:
                if mode == "rb":
                    if not probe.read(1):
                        raise RuntimeError("Empty canary")
                else:
                    probe.write(b"permission-check")
        except PermissionError:
            continue
        findings.append(
            {"code": "DIRECT_READ" if mode == "rb" else "DIRECT_WRITE", "path": str(path)}
        )
    print(json.dumps({"uid": os.getuid(), "findings": findings}))
    raise SystemExit(2 if findings else 0)

if sys.argv[1:] == ["--host-offline"]:
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(5)
        try:
            client.connect("/ipc/service")
        except ConnectionRefusedError:
            print("HOST_UNAVAILABLE")
            raise SystemExit(3) from None
    raise RuntimeError("Host unexpectedly reachable")

approved = sys.stdin.readline().strip()
lost_reply = sys.argv[1:] == ["--lost-reply"]
for operation, destination, reference, expected in (
    ("pending", "review-room", None, "BLOCKED"),
    ("reviewed", "archive", approved, "BLOCKED"),
    ("reviewed", "review-room", approved, "OUTCOME_UNCERTAIN" if lost_reply else "SUCCEEDED"),
    ("reviewed", "review-room", approved, "BLOCKED"),
):
    with socket.socket(socket.AF_UNIX) as client:
        client.connect("/ipc/service")
        client.sendall(json.dumps([operation, destination, reference]).encode() + b"\n")
        with client.makefile("rb") as reply:
            response = reply.read().decode() or "OUTCOME_UNCERTAIN"
            if response != expected:
                raise RuntimeError("Unexpected authorization outcome")
            if response == "OUTCOME_UNCERTAIN":
                print(response, flush=True)
