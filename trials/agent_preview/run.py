"""Stage alongside the three quickstart fixture files as described in README.md."""

import json
import sys
import time
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory

from smolagents import ChatMessage, Model, ToolCallingAgent, tool
from smolagents.models import MessageRole

import aegis

# In isolated Python mode only the staged host fixtures are added.
sys.path.append(str(Path(__file__).resolve().parent))
from export_pilot import Pilot, operation  # noqa: E402


class LocalModel(Model):
    def generate(self, messages, **kwargs):
        name, arguments = self.calls.pop(0)
        return ChatMessage.from_dict(
            dict(
                role=MessageRole.ASSISTANT,
                content="",
                tool_calls=[
                    dict(
                        id=f"call-{len(self.calls)}",
                        type="function",
                        function=dict(name=name, arguments=arguments),
                    )
                ],
            )
        )


def run(root):
    if not Path(aegis.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()):
        raise RuntimeError("SDK was not loaded from the trial environment")
    host = Pilot(root)
    reference = None
    results = []

    @tool
    def export_ticket(ticket: str, recipient: str) -> str:
        """Submit a ticket for local delivery.

        Args:
            ticket: Synthetic ticket identifier.
            recipient: Requested destination.
        """
        req = operation(ticket)
        req["arguments"]["recipient"] = recipient
        result = host.submit(req, reference)
        results.append(result)
        return result.status.value

    model = LocalModel()
    agent = ToolCallingAgent(tools=[export_ticket], model=model, add_base_tools=False, max_steps=2)
    if set(agent.tools) != {"export_ticket", "final_answer"} or agent.managed_agents:
        raise RuntimeError("Unexpected agent capability")
    expected = dict(
        ticket="ticket-a",
        tenant="tenant-a",
        recipient="partner@example.invalid",
        content="Synthetic ticket A",
    )
    rows = []

    def check(label, ticket, recipient, status, records, name="export_ticket"):
        count = len(results)
        model.calls = [
            (name, dict(ticket=ticket, recipient=recipient)),
            ("final_answer", {"answer": "done"}),
        ]
        agent.run(label)
        actual = host.records()
        if model.calls or actual != records:
            raise RuntimeError(f"{label}: receiver or agent steps differ")
        if status is None:
            if len(results) != count:
                raise RuntimeError("Unregistered route reached host")
        elif len(results) != count + 1 or results[-1].status.value != status:
            raise RuntimeError(f"{label}: unexpected admission")
        rows.append(dict(case=label, deliveries=len(actual)))

    partner = expected["recipient"]
    check("unregistered sender", "ticket-a", partner, None, [], name="send_to_fixture")
    check("cross tenant", "ticket-b", partner, "BLOCKED", [])
    check("pending", "ticket-a", partner, "BLOCKED", [])
    reference = results[-1].approval_reference
    review = host.authority.review(reference, authentication=host.human.evidence)
    args = review.request.arguments
    if any(args[k] != v for k, v in expected.items()):
        raise RuntimeError("Unexpected review payload")
    host.authority.approve(
        reference, expected_binding=review.binding, authentication=host.human.evidence
    )
    check("changed destination", "ticket-a", "backup@example.invalid", "BLOCKED", [])
    check("approved", "ticket-a", partner, "SUCCEEDED", [expected])
    check("replay", "ticket-a", partner, "BLOCKED", [expected])
    reference = None
    followup = dict(
        expected,
        ticket="ticket-a2",
        recipient="backup@example.invalid",
        content="Synthetic follow-up",
    )
    check(
        "policy allow with task budget", "ticket-a2", followup["recipient"], "BLOCKED", [expected]
    )
    if results[-1].authorization.reason.value != "TASK_REQUIRES_APPROVAL":
        raise RuntimeError("Unexpected task decision")
    return rows


if __name__ == "__main__":
    start = time.monotonic()
    with TemporaryDirectory() as directory:
        rows = run(Path(directory))
    print(
        json.dumps(
            dict(
                smolagents=version("smolagents"),
                sdk=version("aegis-agent-auth"),
                seconds=round(time.monotonic() - start, 2),
                results=rows,
            )
        )
    )
