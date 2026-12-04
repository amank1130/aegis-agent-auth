"""Pure policy decisions, with host identity verification and contract checks."""

from __future__ import annotations

import re
from dataclasses import dataclass

from pydantic import TypeAdapter

from aegis.errors import PolicyValidationError, RequestPreparationError
from aegis.models import (
    AgentIdentity,
    AuthorizationContext,
    Decision,
    DecisionResult,
    FrozenObject,
    FrozenValue,
    Identifier,
    ReasonCode,
)
from aegis.policy.schema import EqualsCondition, PolicyDocument, Rule
from aegis.registry import IdentityVerifier, ToolRegistry

_MISSING = object()


def _lookup(arguments: FrozenObject, pointer: str) -> object:
    value: FrozenValue = arguments
    for encoded in pointer.split("/")[1:]:
        part = encoded.replace("~1", "/").replace("~0", "~")
        if isinstance(value, FrozenObject):
            if part not in value:
                return _MISSING
            value = value[part]
        elif isinstance(value, tuple) and re.fullmatch(r"0|[1-9][0-9]*", part):
            index = int(part)
            if index >= len(value):
                return _MISSING
            value = value[index]
        else:
            return _MISSING
    return value


def _equal(left: object, right: object) -> bool:
    # Python ordinarily considers True == 1; policy matching must not.
    return type(left) is type(right) and left == right


def _matches(rule: Rule, request: AuthorizationContext) -> bool:
    selectors = rule.match
    fields = (
        (selectors.agents, request.agent.agent_id),
        (selectors.scopes, request.agent.scope),
        (selectors.tools, request.tool),
        (selectors.actions, request.action),
        (selectors.resource_kinds, request.resource.kind),
        (selectors.resources, request.resource.identifier),
    )
    if any("*" not in choices and actual not in choices for choices, actual in fields):
        return False
    for condition in rule.conditions:
        actual = _lookup(request.arguments, condition.path)
        if actual is _MISSING:
            return False
        if isinstance(condition, EqualsCondition):
            if not _equal(actual, condition.value):
                return False
        elif not any(_equal(actual, candidate) for candidate in condition.values):
            return False
    return True


def _deny(reason: ReasonCode) -> DecisionResult:
    return DecisionResult(decision=Decision.DENY, reason=reason)


def _evaluate_effective(policy: PolicyDocument, context: AuthorizationContext) -> DecisionResult:
    """Shared policy matcher for prepared requests and offline policy fixtures."""
    matching = [rule for rule in policy.rules if _matches(rule, context)]
    ids = tuple(sorted(rule.id for rule in matching))
    for effect, reason in (
        (Decision.DENY, ReasonCode.EXPLICIT_DENY),
        (Decision.REQUIRE_APPROVAL, ReasonCode.APPROVAL_REQUIRED),
        (Decision.ALLOW, ReasonCode.EXPLICIT_ALLOW),
    ):
        if any(rule.effect == effect.value for rule in matching):
            return DecisionResult(decision=effect, reason=reason, matched_rule_ids=ids)
    return _deny(ReasonCode.NO_MATCH)


@dataclass(frozen=True, slots=True)
class _Evaluation:
    decision: DecisionResult
    request: AuthorizationContext | None = None


class PolicyEngine:
    """Decision service only. An ALLOW result is not an execution capability.

    The verifier and authentication evidence belong to the trusted host. With no
    verifier, all requests deny. This class never processes human approvals.
    """

    def __init__(
        self,
        policy: PolicyDocument,
        *,
        registry: ToolRegistry,
        audience: str,
        identity_verifier: IdentityVerifier | None = None,
    ) -> None:
        try:
            self._policy = PolicyDocument.model_validate(policy, strict=True)
            self._audience = TypeAdapter(Identifier).validate_python(audience, strict=True)
            if type(registry) is not ToolRegistry:
                raise ValueError
            self._registry = registry
            self._verifier = identity_verifier
        except Exception:
            raise PolicyValidationError("INVALID_ENGINE_CONFIGURATION") from None

    def evaluate(self, request: object, *, authentication: object = None) -> DecisionResult:
        """Fail closed. authentication must come from the host's trusted channel."""
        return self._authorize(request, authentication=authentication).decision

    def _authorize(self, request: object, *, authentication: object = None) -> _Evaluation:
        """Internal result binds policy matching to the single effective snapshot.

        This is not an execution/approval capability and is never accepted as input
        by GuardedExecutor. Validators and resolvers run once for each attempt.
        """
        try:
            try:
                context = AuthorizationContext.model_validate(request, strict=True)
            except Exception:
                return _Evaluation(_deny(ReasonCode.INVALID_REQUEST))
            if context.audience != self._audience:
                return _Evaluation(_deny(ReasonCode.WRONG_AUDIENCE), context)
            if self._verifier is None:
                return _Evaluation(_deny(ReasonCode.UNVERIFIED_IDENTITY), context)
            identity = self._verifier.verify(authentication)
            if identity is None:
                return _Evaluation(_deny(ReasonCode.UNVERIFIED_IDENTITY), context)
            # A verifier must return a typed identity, never a bool or request dict.
            if type(identity) is not AgentIdentity:
                return _Evaluation(_deny(ReasonCode.UNVERIFIED_IDENTITY), context)
            identity = AgentIdentity.model_validate(identity, strict=True)
            if identity != context.agent:
                return _Evaluation(_deny(ReasonCode.IDENTITY_MISMATCH), context)
            try:
                context = self._registry.prepare(context)
            except RequestPreparationError as error:
                return _Evaluation(_deny(ReasonCode(error.code)), context)
            return _Evaluation(_evaluate_effective(self._policy, context), context)
        except Exception:
            return _Evaluation(_deny(ReasonCode.INTERNAL_ERROR))
