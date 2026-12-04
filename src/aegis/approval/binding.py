"""Versioned canonical binding of the complete effective authorization request."""

from __future__ import annotations

import hashlib
import hmac
import json
import re

from aegis.approval.models import ApprovalCode, ApprovalValidationError
from aegis.models import AuthorizationContext
from aegis.policy.schema import PolicyDocument


def canonical(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False
    ).encode("ascii")


def policy_digest(policy: PolicyDocument) -> str:
    return hashlib.sha256(canonical(policy.model_dump(mode="json"))).hexdigest()


def request_binding(key: bytes, namespace: str, request: AuthorizationContext, digest: str) -> str:
    payload = {
        "version": "aegis.approval.v1",
        "authority": namespace,
        "request": request.model_dump(mode="json"),
        "policy_digest": digest,
    }
    return hmac.new(key, canonical(payload), hashlib.sha256).hexdigest()


def reference_hash(reference: object) -> str:
    # token_urlsafe(32): 256 bits, canonical unpadded base64url (43 characters).
    if (
        type(reference) is not str
        or re.fullmatch(r"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]", reference) is None
    ):
        raise ApprovalValidationError(ApprovalCode.INVALID_REFERENCE)
    return hashlib.sha256(
        b"aegis.approval.reference.v1\x00" + reference.encode("ascii")
    ).hexdigest()
