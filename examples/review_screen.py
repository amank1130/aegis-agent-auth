"""Loopback browser adapter for one synthetic export task."""

import uuid
from pathlib import Path

from export_pilot import Pilot, operation
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from aegis import ApprovalReview


def install_review_screen(
    app: FastAPI, directory: Path, agent_key: str, human_key: str, payload
) -> None:
    workspace = directory / uuid.uuid4().hex
    workspace.mkdir()
    pilot = Pilot(workspace)
    current = None

    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    @app.get("/workspace/{role}", response_class=HTMLResponse)
    def page(role: str) -> HTMLResponse:
        if role not in {"agent", "reviewer"}:
            raise HTTPException(404)
        return HTMLResponse(
            Path(__file__).with_name("review.html").read_text(encoding="utf-8"),
            headers={
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; "
                "style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; "
                "base-uri 'none'; form-action 'none'",
            },
        )

    @app.post("/workspace/{role}/{action}")
    async def act(role: str, action: str, request: Request) -> JSONResponse:
        nonlocal current
        fields = {
            ("agent", "status"): set(),
            ("agent", "request"): {"recipient"},
            ("agent", "send"): {"id", "recipient"},
            ("reviewer", "status"): set(),
            ("reviewer", "approve"): {"id", "binding"},
            ("reviewer", "reject"): {"id", "binding"},
        }
        if (role, action) not in fields:
            raise HTTPException(404)
        body = await payload(
            request, agent_key if role == "agent" else human_key, fields[role, action]
        )
        if "recipient" in body and body["recipient"] not in (
            "partner@example.invalid",
            "backup@example.invalid",
        ):
            raise HTTPException(400, "Invalid recipient")
        if "id" in body and (current is None or current[0]["request_id"] != body["id"]):
            raise HTTPException(409, "Request changed. Refresh the workspace.")
        message = ""
        if action == "request":
            op = operation()
            op["request_id"] = uuid.uuid4().hex
            op["arguments"]["recipient"] = body["recipient"]
            result = pilot.submit(op)
            if not result.approval_reference:
                raise HTTPException(403, "Request blocked")
            current = (op, result.approval_reference)
            message = "Requested review"
        elif action == "send" and current:
            op = {
                **current[0],
                "arguments": {**current[0]["arguments"], "recipient": body["recipient"]},
            }
            result = pilot.submit(op, current[1])
            message = result.status.value + " / " + (result.approval_reason or result.reason).value
        elif action in ("approve", "reject") and current:
            decide = pilot.authority.approve if action == "approve" else pilot.authority.reject
            decision = decide(
                current[1], expected_binding=body["binding"], authentication=pilot.human.evidence
            )
            message = decision.reason.value
        data = {"message": message, "records": pilot.records(), "operation": None}
        if current:
            data["operation"] = current[0]
            if role == "reviewer":
                review = pilot.authority.review(current[1], authentication=pilot.human.evidence)
                data["state"] = review.state.value
                if isinstance(review, ApprovalReview):
                    data.update(
                        operation=review.request.model_dump(mode="json"), binding=review.binding
                    )
        return JSONResponse(data, headers={"Cache-Control": "no-store"})
