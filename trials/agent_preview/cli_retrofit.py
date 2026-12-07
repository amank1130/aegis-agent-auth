"""Exercise the installed smolagent CLI against a synthetic loopback origin."""

import json
import os
import sys
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.metadata import entry_points, version
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic
from unittest.mock import patch

from smolagents import ChatMessage, CodeAgent, Model, cli
from smolagents.default_tools import VisitWebpageTool
from smolagents.local_python_executor import InterpreterError
from smolagents.models import MessageRole

from aegis import (
    AgentIdentity,
    ApprovalAuthority,
    ApproverIdentity,
    ExecutableToolRegistry,
    GuardedExecutor,
    Resource,
    SQLiteAuditJournal,
    ToolArguments,
    ToolBinding,
    ToolSpec,
    load_policy,
)


class Visit(ToolArguments):
    url: str


class Session:
    def __init__(self, identity):
        self.identity = identity
        self.evidence = object()

    def verify(self, authentication):
        return self.identity if authentication is self.evidence else None


class FixtureModel(Model):
    def generate(self, messages, **kwargs):
        if self.used:
            raise RuntimeError("Unexpected second model call")
        self.used = True
        return ChatMessage(
            role=MessageRole.ASSISTANT,
            content=f"<code>final_answer({self.tool_name}(url={self.url!r}))</code>",
        )


def rehearse(root, origin, hits):
    worker = Session(AgentIdentity(agent_id="reader", scope="trial"))
    delegate = Session(AgentIdentity(agent_id="delegate", scope="trial"))
    verified = []

    class HostVerifier:
        def verify(self, authentication):
            identity = worker.verify(authentication) or delegate.verify(authentication)
            if identity:
                verified.append(identity.agent_id)
            return identity

    reviewer = Session(ApproverIdentity(approver_id="reviewer", scope="trial"))
    journal = SQLiteAuditJournal(root / "audit.sqlite3")
    authority = ApprovalAuthority(
        journal=journal,
        audience="cli",
        approver_verifier=reviewer,
        allowed_approvers=frozenset({reviewer.identity}),
    )
    urls = {origin + "/" + label: label for label in ("public", "review", "other")}
    urls[origin + "/review-copy"] = "review"

    def resolve(*, arguments, action, identity):
        return Resource(kind="page", identifier=urls.get(arguments["url"], "unknown"))

    raw = VisitWebpageTool()

    def fetch(context):
        return raw(url=context.arguments["url"])

    spec = ToolSpec("page", "v1", frozenset({"read"}), Visit, resolve)
    executor = GuardedExecutor(
        load_policy(Path(__file__).with_name("cli-policy.yaml").read_bytes()),
        registry=ExecutableToolRegistry([ToolBinding(spec, fetch)]),
        identity_verifier=HostVerifier(),
        approval_authority=authority,
        journal=journal,
        audience="cli",
    )
    reference = None
    outcomes = []

    def guarded_fetch(url, session=worker):
        result = executor.execute(
            dict(
                request_id="visit-1",
                audience="cli",
                agent=session.identity.model_dump(),
                tool="page",
                tool_revision="v1",
                action="read",
                resource=dict(kind="page", identifier=urls.get(url, "unknown")),
                arguments=dict(url=url),
            ),
            authentication=session.evidence,
            approval_reference=reference,
        )
        outcomes.append(result)
        return result.output if result.status.value == "SUCCEEDED" else result.status.value

    class GuardedVisit(VisitWebpageTool):
        def forward(self, url: str) -> str:
            return guarded_fetch(url)

    class ReadPage(GuardedVisit):
        name = "read_page"

    entry = next(
        ep for ep in entry_points(group="console_scripts") if ep.value == "smolagents.cli:main"
    )
    model = FixtureModel()
    model.tool_name = "visit_webpage"
    rows = []

    def exercise(label, page, expected_status, expected_path):
        before = list(hits)
        n = len(outcomes)
        model.url = origin + "/" + page
        model.used = False
        entry.load()()
        if not model.used or hits != before + ([expected_path] if expected_path else []):
            raise RuntimeError(f"{label}: receiver mismatch")
        if expected_status and (
            len(outcomes) != n + 1 or outcomes[-1].status.value != expected_status
        ):
            raise RuntimeError(f"{label}: unexpected guard outcome")
        if expected_path and expected_status and "synthetic page" not in outcomes[-1].output:
            raise RuntimeError("Upstream tool failed to return page")
        rows.append([label, len(hits) - len(before)])

    with ExitStack() as stack:
        stack.enter_context(
            patch.object(sys, "argv", [entry.name, "Read fixture", "--tools", "visit_webpage"])
        )
        stack.enter_context(patch.object(cli, "load_model", return_value=model))
        stack.enter_context(patch.object(cli, "load_dotenv", return_value=False))
        exercise("upstream control", "review", None, "/review")
        stack.enter_context(
            patch.dict(
                cli.TOOL_MAPPING, {"visit_webpage": GuardedVisit, "read_page": ReadPage}, clear=True
            )
        )
        exercise("explicit allow", "public", "SUCCEEDED", "/public")
        exercise("default deny", "other", "BLOCKED", None)
        exercise("pending", "review", "BLOCKED", None)
        reference = outcomes[-1].approval_reference
        review = authority.review(reference, authentication=reviewer.evidence)
        if review.request.arguments["url"] != origin + "/review":
            raise RuntimeError("Unexpected review")
        authority.approve(
            reference, expected_binding=review.binding, authentication=reviewer.evidence
        )

        class DelegateVisit(VisitWebpageTool):
            def forward(self, url: str) -> str:
                return guarded_fetch(url, delegate)

        class DelegateTask(Model):
            def generate(self, messages, **kwargs):
                return ChatMessage(
                    role=MessageRole.ASSISTANT,
                    content="<code>final_answer(researcher(task='read the fixture'))</code>",
                )

        child_model = FixtureModel()
        child_model.tool_name = "visit_webpage"
        child_model.url = origin + "/review"
        child_model.used = False
        child = CodeAgent(
            tools=[DelegateVisit()],
            model=child_model,
            name="researcher",
            description="Reads the synthetic page",
            max_steps=1,
        )
        manager = CodeAgent(
            tools=[GuardedVisit(), ReadPage()],
            managed_agents=[child],
            model=DelegateTask(),
            max_steps=1,
        )
        before = list(hits)
        prior = len(outcomes)
        python_executor = manager.python_executor
        python_executor.send_tools(manager.tools)
        try:
            python_executor(f"import requests\nrequests.get({(origin + '/review')!r}, timeout=2)")
        except InterpreterError as error:
            if "Import of requests is not allowed" not in str(error):
                raise
        else:
            raise RuntimeError("Expected the host executor to reject the HTTP client import")
        if hits != before or len(outcomes) != prior:
            raise RuntimeError("Import probe reached the receiver or guarded tool")
        print("Host executor authorized imports:", sorted(python_executor.authorized_imports))
        rows.append(["host rejected requests import", 0])
        before = list(hits)
        prior = len(outcomes)
        verified.clear()
        manager.run("Delegate the fixture read")
        if (
            not child_model.used
            or len(outcomes) != prior + 1
            or set(verified) != {"delegate"}
            or outcomes[-1].tool_invoked
            or outcomes[-1].approval_reason.value != "APPROVAL_BINDING_MISMATCH"
            or hits != before
        ):
            raise RuntimeError(
                f"Delegation check failed: {verified}, {outcomes[-1].approval_reason}"
            )
        rows.append(["delegate using reader approval", 0])
        verified.clear()
        sys.argv.append("read_page")
        model.tool_name = "read_page"
        exercise("changed approved URL", "review-copy", "BLOCKED", None)
        manager.model = model
        model.url = origin + "/review"
        for label, tool, status, path in (
            ("manager approved", "read_page", "SUCCEEDED", ["/review"]),
            ("manager replay", "visit_webpage", "BLOCKED", []),
        ):
            model.tool_name = tool
            model.used = False
            before = list(hits)
            prior = len(outcomes)
            verified.clear()
            manager.run("Read the approved fixture")
            if (
                not model.used
                or len(outcomes) != prior + 1
                or set(verified) != {"reader"}
                or outcomes[-1].status.value != status
                or outcomes[-1].tool_invoked != bool(path)
                or hits != before + path
            ):
                raise RuntimeError(f"{label}: unexpected identity, outcome or receiver record")
            if not path and outcomes[-1].approval_reason.value != "APPROVAL_CONSUMED":
                raise RuntimeError("Expected a consumed approval on replay")
            rows.append([label, len(hits) - len(before)])
    return rows


if __name__ == "__main__":
    if version("smolagents") != "1.22.0":
        raise RuntimeError("Unexpected upstream version")
    hits = []

    class Receiver(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"<p>synthetic page</p>")

        def log_message(self, *args):
            pass

    start = monotonic()
    os.environ["NO_PROXY"] = "127.0.0.1"
    with ThreadingHTTPServer(("127.0.0.1", 0), Receiver) as server, TemporaryDirectory() as root:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            rows = rehearse(Path(root), f"http://127.0.0.1:{server.server_port}", hits)
        finally:
            server.shutdown()
            thread.join()
    print(json.dumps(dict(seconds=round(monotonic() - start, 2), cases=rows)))
