"""Run the synthetic demo with a single loopback-only Uvicorn process."""

import copy
import hmac
import json
import os
from pathlib import Path

from approval_workflow import ExampleHumanVerifier
from evaluate_policy import ExampleHostVerifier, ReadArguments, resolve_resource
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from guarded_execution import synthetic_read
from review_screen import install_review_screen

from aegis import (
    ApprovalAuthority,
    ApprovalReview,
    ApproverIdentity,
    ExecutableToolRegistry,
    GuardedExecutor,
    SQLiteAuditJournal,
    ToolBinding,
    ToolSpec,
    load_policy,
)


def unique_fields(pairs: list[tuple]) -> dict:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate field")
    return fields


async def payload(request: Request, token: str, required: set, optional: tuple = ()) -> dict:
    headers = request.headers.getlist("authorization")
    if len(headers) != 1 or not hmac.compare_digest(
        headers[0].encode(), f"Bearer {token}".encode()
    ):
        raise HTTPException(401, "Authentication required")
    if request.headers.get("content-type", "").split(";")[0].strip() != "application/json":
        raise HTTPException(415, "JSON required")
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > 16384:
            raise HTTPException(413, "Body too large")
        data.extend(chunk)
    try:
        body = json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields)
    except (ValueError, RecursionError):
        raise HTTPException(400, "Invalid JSON") from None
    if type(body) is not dict or not required <= body.keys() <= required.union(optional):
        raise HTTPException(400, "Invalid fields")
    return body


def create_app(directory: Path | None = None) -> FastAPI:
    agent_key, human_key = (os.environ.get(k, "") for k in ("AEGIS_AGENT_KEY", "AEGIS_HUMAN_KEY"))
    if agent_key == human_key or not all(
        k.isascii() and k.isalnum() and len(k) >= 32 for k in (agent_key, human_key)
    ):
        raise ValueError("Configure distinct random alphanumeric demo keys of 32+ characters")
    directory = directory or Path(__file__).resolve().parents[1] / ".verification"
    directory.mkdir(exist_ok=True)
    journal = SQLiteAuditJournal(directory / "http-demo.sqlite3")
    base = load_policy((Path(__file__).parent / "policies/read_only.yaml").read_bytes())
    rules = base.model_dump(mode="json")
    conditional = copy.deepcopy(rules["rules"][0])
    conditional.update(id="review-private", effect="REQUIRE_APPROVAL")
    conditional["match"]["resources"] = ["private"]
    rules["rules"].append(conditional)
    agent, human = object(), object()
    authority = ApprovalAuthority(
        journal=journal,
        audience="local-example",
        approver_verifier=ExampleHumanVerifier(human),
        allowed_approvers=frozenset({ApproverIdentity(approver_id="human-reviewer", scope="demo")}),
    )
    spec = ToolSpec("documents", "v1", frozenset({"read"}), ReadArguments, resolve_resource)
    executor = GuardedExecutor(
        load_policy(json.dumps(rules)),
        journal=journal,
        audience="local-example",
        identity_verifier=ExampleHostVerifier(agent),
        approval_authority=authority,
        registry=ExecutableToolRegistry([ToolBinding(spec, synthetic_read)]),
    )
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    def reply(data: dict, status: int = 200) -> JSONResponse:
        return JSONResponse(data, status_code=status, headers={"Cache-Control": "no-store"})

    @app.post("/execute")
    async def execute(request: Request) -> JSONResponse:
        body = await payload(request, agent_key, {"request"}, ("reference",))
        if "reference" in body and type(body["reference"]) is not str:
            raise HTTPException(400, "Invalid reference")
        result = executor.execute(
            body["request"], authentication=agent, approval_reference=body.get("reference")
        )
        data = {
            "status": result.status.value,
            "reason": result.reason.value,
            "authorization": result.authorization.decision.value,
        }
        if result.approval_reference:
            return reply({**data, "reference": result.approval_reference}, 202)
        if result.status.value == "SUCCEEDED":
            return reply({**data, "output": result.output})
        return reply(data, 403 if result.status.value == "BLOCKED" else 500)

    @app.post("/review")
    async def review(request: Request) -> JSONResponse:
        body = await payload(request, human_key, {"reference"})
        result = authority.review(body["reference"], authentication=human)
        if not isinstance(result, ApprovalReview):
            return reply({"reason": result.reason.value}, 403)
        return reply(
            {
                "request": result.request.model_dump(mode="json"),
                "binding": result.binding,
                "state": result.state.value,
                "expires_at_ns": result.expires_at_ns,
            }
        )

    @app.post("/approve")
    async def approve(request: Request) -> JSONResponse:
        body = await payload(request, human_key, {"reference", "binding"})
        result = authority.approve(
            body["reference"], expected_binding=body["binding"], authentication=human
        )
        return reply(
            {"state": result.state.value, "reason": result.reason.value},
            200 if result.reason.value == "APPROVAL_APPROVED" else 403,
        )

    install_review_screen(app, directory, agent_key, human_key, payload)
    return app


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(create_app(), host="127.0.0.1", port=8000, access_log=False)
