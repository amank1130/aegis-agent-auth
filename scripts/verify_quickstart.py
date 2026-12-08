"""Run the documented interactive example twice and verify its receiver records."""

import ast
import subprocess
import sys


def check_run(answer, records):
    run = subprocess.run(
        [sys.executable, "examples/export_pilot.py"],
        input=answer + "\n",
        text=True,
        stdout=subprocess.PIPE,
        timeout=60,
        check=True,
    )
    remaining = run.stdout
    stages = ["Other tenant: BLOCKED; deliveries=0", "Waiting for review; deliveries=0"]
    if records:
        stages.extend(["Approved send: SUCCEEDED; deliveries=1", "Replay: BLOCKED; deliveries=1"])
    for stage in [*stages, "Receiver records: "]:
        _, found, remaining = remaining.partition(stage)
        if not found:
            raise RuntimeError(f"Quickstart {answer or 'decline'} missing expected step: {stage}")
    if ast.literal_eval(remaining.strip()) != records:
        raise RuntimeError(f"Quickstart {answer or 'decline'} receiver mismatch: {remaining}")
    print(f"Quickstart {answer or 'decline'} passed with {len(records)} receiver records")


if __name__ == "__main__":
    check_run(
        "APPROVE",
        [
            {
                "ticket": "ticket-a",
                "tenant": "tenant-a",
                "recipient": "partner@example.invalid",
                "content": "Synthetic ticket A",
            }
        ],
    )
    check_run("", [])
