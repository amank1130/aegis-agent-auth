"""Evidence returned only by a trusted receipt-aware connector."""

from enum import StrEnum

from pydantic import Field, model_validator

from aegis.models import Identifier, StrictModel


class ReceiptCode(StrEnum):
    CONFIRMED = "CONFIRMED"
    ALREADY_CONFIRMED = "ALREADY_CONFIRMED"
    QUEUED = "QUEUED"
    REFUSED = "REFUSED"
    VERSION_UNAVAILABLE = "VERSION_UNAVAILABLE"
    LIMIT_REACHED = "LIMIT_REACHED"
    CONFLICT = "CONFLICT"


class ConnectorReceipt(StrictModel):
    operation_id: Identifier = Field(repr=False)
    code: ReceiptCode
    provider_reference: Identifier | None = Field(default=None, repr=False)

    @model_validator(mode="after")
    def check_evidence(self) -> "ConnectorReceipt":
        accepted = self.code in {
            ReceiptCode.CONFIRMED,
            ReceiptCode.ALREADY_CONFIRMED,
            ReceiptCode.QUEUED,
        }
        if accepted != (self.provider_reference is not None):
            raise ValueError("INVALID_RECEIPT_EVIDENCE")
        return self
