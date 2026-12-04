"""Conservative redaction: persist no caller-controlled text at all.

Metadata is projected into domain-separated keyed references. Raw arguments,
credentials, outputs, exceptions, resource names, and identifiers never enter
events. No heuristic secret detector or configurable field bypass is needed.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets

from aegis.models import AuthorizationContext


class AuditRedactor:
    def __init__(self) -> None:
        # Ephemeral by design: pseudonym references correlate only within this run.
        self._key = secrets.token_bytes(32)

    def reference(self, domain: str, value: object) -> str:
        encoded = json.dumps(
            value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False
        ).encode("ascii")
        return hmac.new(
            self._key, domain.encode("ascii") + b"\x00" + encoded, hashlib.sha256
        ).hexdigest()

    def request_references(self, request: AuthorizationContext | None) -> dict[str, str]:
        if request is None:
            return {}
        return {
            "request_ref": self.reference("request", request.model_dump(mode="json")),
            "principal_ref": self.reference("principal", request.agent.model_dump(mode="json")),
            "scope_ref": self.reference("scope", request.agent.scope),
            "tool_ref": self.reference(
                "tool", [request.tool, request.tool_revision, request.action]
            ),
            "resource_ref": self.reference("resource", request.resource.model_dump(mode="json")),
        }
