"""HTTP regression checks. Run with the demo-test dependencies installed."""

import asyncio
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import http_demo
import httpx

from aegis import SQLiteAuditJournal


class DemoTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        journal = SQLiteAuditJournal(Path(directory) / "audit.sqlite3")
        self.enterContext(patch.object(http_demo, "SQLiteAuditJournal", return_value=journal))
        self.handler = self.enterContext(
            patch.object(http_demo, "synthetic_read", wraps=http_demo.synthetic_read)
        )
        self.enterContext(
            patch.dict(os.environ, AEGIS_AGENT_KEY="a" * 32, AEGIS_HUMAN_KEY="h" * 32)
        )
        self.app = http_demo.create_app(Path(directory))
        self.agent = {"Authorization": "Bearer " + "a" * 32}
        self.human = {"Authorization": "Bearer " + "h" * 32}
        self.operation = {
            "request_id": "demo",
            "agent": {"agent_id": "reader", "scope": "demo"},
            "audience": "local-example",
            "tool": "documents",
            "tool_revision": "v1",
            "action": "read",
            "arguments": {"document_id": "private"},
            "resource": {"kind": "document", "identifier": "private"},
        }

    def post(self, path, **kwargs):
        async def send():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self.app), base_url="http://localhost"
            ) as client:
                return await client.post(path, **kwargs)

        return asyncio.run(send())

    def test_review_execution_replay(self):
        body = {"request": self.operation}

        def execute():
            return self.post("/execute", json=body, headers=self.agent)

        pending = execute()
        self.assertEqual(pending.status_code, 202)
        ref = {"reference": pending.json()["reference"]}
        self.assertEqual(self.post("/review", json=ref, headers=self.agent).status_code, 401)
        review = self.post("/review", json=ref, headers=self.human).json()
        self.assertEqual(review["request"]["arguments"]["mode"], "read")
        proof = {**ref, "binding": review["binding"]}
        self.assertEqual(self.post("/approve", json=proof, headers=self.agent).status_code, 401)
        self.assertEqual(self.post("/approve", json=proof, headers=self.human).status_code, 200)
        body.update(ref)
        self.operation["request_id"] = "changed"
        self.assertEqual(execute().status_code, 403)
        self.handler.assert_not_called()
        self.operation["request_id"] = "demo"
        self.assertEqual(execute().json()["output"]["text"], "synthetic content")
        self.assertEqual(execute().status_code, 403)
        self.handler.assert_called_once()

    def test_browser_export_workflow(self):
        def agent(action, **body):
            return self.post("/workspace/agent/" + action, json=body, headers=self.agent)

        def reviewer(action, **body):
            return self.post("/workspace/reviewer/" + action, json=body, headers=self.human)

        recipient = "partner@example.invalid"
        for decision in ("reject", "approve"):
            pending = agent("request", recipient=recipient).json()
            request_id = pending["operation"]["request_id"]
            self.assertEqual(pending["records"], [])
            review = reviewer("status").json()
            self.assertEqual(review["operation"]["arguments"]["content"], "Synthetic ticket A")
            self.assertEqual(review["operation"]["arguments"]["recipient"], recipient)
            proof = {"id": request_id, "binding": review["binding"]}
            unauthorized = self.post("/workspace/reviewer/approve", json=proof, headers=self.agent)
            self.assertEqual(unauthorized.status_code, 401)
            self.assertEqual(reviewer(decision, **proof).json()["records"], [])
            if decision == "approve":
                changed = agent("send", id=request_id, recipient="backup@example.invalid").json()
                self.assertEqual(changed["records"], [])
                self.assertIn("BLOCKED", changed["message"])
            result = agent("send", id=request_id, recipient=recipient).json()
            if decision == "reject":
                self.assertEqual(result["records"], [])
            else:
                self.assertEqual([r["recipient"] for r in result["records"]], [recipient])
                replay = agent("send", id=request_id, recipient=recipient).json()
                self.assertIn("BLOCKED", replay["message"])
                self.assertEqual(replay["records"], result["records"])

    def test_boundaries(self):
        for headers in ({}, self.human):
            self.assertEqual(
                self.post(
                    "/execute", json={"request": self.operation}, headers=headers
                ).status_code,
                401,
            )
        for raw, expected in [('{"request":{"a":1,"a":2}}', 400), (" " * 16385, 413)]:
            response = self.post(
                "/execute", content=raw, headers={**self.agent, "Content-Type": "application/json"}
            )
            self.assertEqual(response.status_code, expected)
        for identifier, status in (("unknown", 403), ("public", 200)):
            self.operation["resource"]["identifier"] = identifier
            self.operation["arguments"]["document_id"] = identifier
            if status == 200:
                self.handler.assert_not_called()
            self.assertEqual(
                self.post(
                    "/execute", json={"request": self.operation}, headers=self.agent
                ).status_code,
                status,
            )
        self.handler.assert_called_once()


if __name__ == "__main__":
    unittest.main()
