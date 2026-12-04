"""Offline policy regression checks on synthetic effective requests."""

import argparse
import json
import sys
from pathlib import Path
from typing import Literal
from uuid import UUID

from pydantic import Field

from aegis.audit.inspect import inspect_task
from aegis.models import AuthorizationContext, Identifier, StrictModel
from aegis.policy.engine import _evaluate_effective
from aegis.policy.loader import MAX_POLICY_BYTES, load_policy


class Case(StrictModel):
    name: Identifier
    expected: Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]
    request: AuthorizationContext


class Suite(StrictModel):
    cases: list[Case] = Field(min_length=1, max_length=256)


def _read(path: Path, limit: int) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError
    return data


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aegis")
    commands = parser.add_subparsers(required=True, dest="command")
    task = commands.add_parser("task", help="Inspect task state")
    inspect = task.add_subparsers(required=True).add_parser("inspect")
    inspect.add_argument("--journal", required=True, type=Path)
    inspect.add_argument("--task-id", required=True, type=UUID)
    verify = commands.add_parser(
        "verify", help="Check policy decisions against synthetic effective requests"
    )
    verify.add_argument("policy", type=Path)
    verify.add_argument("suite", type=Path)
    verify.add_argument(
        "--require-rule-coverage",
        action="store_true",
        help="Require each rule to independently determine a tested decision or reason",
    )
    args = parser.parse_args(argv)
    if args.command == "task":
        try:
            print(json.dumps(inspect_task(args.journal, args.task_id), indent=2))
            return 0
        except Exception:
            print(
                "Inspection failed: unknown task or unavailable or invalid journal.",
                file=sys.stderr,
            )
            return 2
    try:
        policy = load_policy(_read(args.policy, MAX_POLICY_BYTES))
        data = json.loads(_read(args.suite, 1_048_576).decode(), object_pairs_hook=_unique)
        suite = Suite.model_validate(data)
        if len({case.name for case in suite.cases}) != len(suite.cases):
            raise ValueError
        failed = False
        effects = {rule.id: rule.effect for rule in policy.rules}
        uncovered = set(effects)
        for case in suite.cases:
            result = _evaluate_effective(policy, case.request)
            ok = result.decision.value == case.expected
            failed |= not ok
            if args.require_rule_coverage and ok:
                # Only the sole matching rule of the winning effect can change
                # the decision or reason when removed (including explicit vs default deny).
                winners = [
                    rule_id
                    for rule_id in result.matched_rule_ids
                    if effects[rule_id] == result.decision.value
                ]
                if len(winners) == 1:
                    uncovered.discard(winners[0])
            print(
                f"{'PASS' if ok else 'FAIL'} {case.name} expected={case.expected} "
                f"actual={result.decision.value} reason={result.reason.value} "
                f"matched={','.join(result.matched_rule_ids) or '-'}"
            )
        if args.require_rule_coverage:
            print(f"Rule coverage: {len(effects) - len(uncovered)}/{len(effects)}")
            for rule_id in sorted(uncovered):
                print(f"UNCOVERED {rule_id}")
            failed |= bool(uncovered)
        return int(failed)
    except Exception:
        print(
            "Verification error: invalid policy or suite, unreadable input, or evaluation failure.",
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())
