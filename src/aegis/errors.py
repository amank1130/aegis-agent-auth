"""Safe, stable errors: messages never interpolate request or policy contents."""


class PolicyValidationError(ValueError):
    """A policy could not be safely loaded or validated."""

    def __init__(self, code: str = "INVALID_POLICY") -> None:
        self.code = code
        super().__init__(code)


class RegistryError(ValueError):
    """A tool registration is invalid."""


class AuditPersistenceError(RuntimeError):
    """Audit storage failed. The message contains no input or database details."""

    def __init__(self) -> None:
        super().__init__("AUDIT_UNAVAILABLE")


class RequestPreparationError(ValueError):
    """A request does not satisfy its registered tool contract."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class ToolOutcomeUnknown(Exception):
    """Trusted handler could not confirm whether its external effect occurred."""
