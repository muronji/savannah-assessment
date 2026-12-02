"""Request and response schemas: the API's input-validation layer.

Security choices:
- extra="forbid": unknown fields are rejected. A client can't smuggle in fields such as
  provider_id or status (mass assignment, OWASP API Security Top 10 API3).
- Every string has a length limit and, where possible, a strict pattern.
- Synthetic-data guards: identifiers must carry a SYN marker and emails must use the reserved
  example.com/.org/.net domains, so real people's data is rejected rather than stored.
- Data minimisation: no patient names are collected. A claim identifies the patient only by a
  (synthetic) insurance member number.
"""
from __future__ import annotations

import datetime
import uuid
from decimal import Decimal
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

MAX_SERVICE_AGE_DAYS = 365  # claims must be submitted within a year of the service

# ---------------------------------------------------------------- shared field types
ICD10Code = Annotated[str, Field(pattern=r"^[A-TV-Z][0-9][0-9AB](\.[0-9A-TV-Z]{1,4})?$", max_length=8)]
PayorCode = Annotated[str, Field(pattern=r"^PAYOR-SYN-[0-9]{3}$")]
MemberNumber = Annotated[str, Field(pattern=r"^SYN-MEM-[0-9]{6}$")]
SafeText = Annotated[str, Field(min_length=2, max_length=200, pattern=r"^[A-Za-z0-9 .,'&()/-]+$")]


class StrictInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# ---------------------------------------------------------------- providers
class ProviderType(StrEnum):
    HOSPITAL = "HOSPITAL"
    CLINIC = "CLINIC"
    PHARMACY = "PHARMACY"
    LABORATORY = "LABORATORY"


class ProviderCreate(StrictInput):
    name: SafeText
    provider_type: ProviderType
    registration_number: Annotated[str, Field(pattern=r"^SYN-REG-[0-9]{6}$")]
    county: Annotated[str, Field(min_length=3, max_length=40, pattern=r"^[A-Za-z' -]+$")]
    contact_email: Annotated[
        str, Field(max_length=254, pattern=r"^[A-Za-z0-9._%+-]{1,64}@example\.(com|org|net)$")
    ]


class ProviderOut(BaseModel):
    id: uuid.UUID
    name: str
    provider_type: ProviderType
    registration_number: str
    county: str
    contact_email: str
    created_at: datetime.datetime


# ---------------------------------------------------------------- claims
class ClaimStatus(StrEnum):
    SUBMITTED = "SUBMITTED"
    UNDER_REVIEW = "UNDER_REVIEW"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    PAID = "PAID"


# Claim lifecycle: the only allowed status changes. Anything else is rejected with 409.
ALLOWED_TRANSITIONS: dict[ClaimStatus, frozenset[ClaimStatus]] = {
    ClaimStatus.SUBMITTED: frozenset({ClaimStatus.UNDER_REVIEW, ClaimStatus.REJECTED}),
    ClaimStatus.UNDER_REVIEW: frozenset({ClaimStatus.APPROVED, ClaimStatus.REJECTED}),
    ClaimStatus.APPROVED: frozenset({ClaimStatus.PAID}),
    ClaimStatus.REJECTED: frozenset(),
    ClaimStatus.PAID: frozenset(),
}


def allowed_previous_states(target: ClaimStatus) -> list[str]:
    return [str(src) for src, targets in ALLOWED_TRANSITIONS.items() if target in targets]


class ClaimCreate(StrictInput):
    payor_code: PayorCode
    member_number: MemberNumber
    service_date: datetime.date
    diagnosis_codes: Annotated[list[ICD10Code], Field(min_length=1, max_length=10)]
    total_amount: Annotated[Decimal, Field(gt=0, le=Decimal("10000000.00"), max_digits=12, decimal_places=2)]
    currency: Literal["KES"]

    @field_validator("service_date")
    @classmethod
    def service_date_in_window(cls, value: datetime.date) -> datetime.date:
        today = datetime.datetime.now(datetime.timezone.utc).date()
        if value > today:
            raise ValueError("service_date cannot be in the future")
        if (today - value).days > MAX_SERVICE_AGE_DAYS:
            raise ValueError(f"service_date is older than {MAX_SERVICE_AGE_DAYS} days")
        return value

    @field_validator("diagnosis_codes")
    @classmethod
    def unique_codes(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("diagnosis_codes must not contain duplicates")
        return value


class ClaimStatusUpdate(StrictInput):
    status: ClaimStatus
    reason: SafeText | None = None


class ClaimOut(BaseModel):
    id: uuid.UUID
    provider_id: uuid.UUID
    payor_code: str
    member_number: str
    service_date: datetime.date
    diagnosis_codes: list[str]
    total_amount: Decimal
    currency: str
    status: ClaimStatus
    created_at: datetime.datetime
    updated_at: datetime.datetime


class ClaimEventOut(BaseModel):
    status: ClaimStatus
    changed_by: str
    reason: str | None
    created_at: datetime.datetime
