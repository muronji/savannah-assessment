"""Input validation (schema level). No database or network needed."""
from __future__ import annotations

import datetime

import pytest
from pydantic import ValidationError

from app.models import ClaimCreate, ClaimStatusUpdate, ProviderCreate
from tests.conftest import valid_claim


def test_valid_claim_is_accepted():
    claim = ClaimCreate(**valid_claim())
    assert claim.currency == "KES"


@pytest.mark.parametrize("field,value", [
    ("provider_id", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),  # mass assignment: claim for another provider
    ("status", "APPROVED"),                                    # mass assignment: self-approve
    ("patient_name", "Jane Doe"),                              # data minimisation: names not collected
])
def test_unknown_fields_are_rejected(field, value):
    with pytest.raises(ValidationError) as exc:
        ClaimCreate(**valid_claim(**{field: value}))
    assert exc.value.errors()[0]["type"] == "extra_forbidden"


@pytest.mark.parametrize("member_number", ["12345678", "SYN-MEM-12", "MEM-000123", "SYN-MEM-000123; DROP TABLE claims"])
def test_non_synthetic_or_malformed_member_numbers_are_rejected(member_number):
    with pytest.raises(ValidationError):
        ClaimCreate(**valid_claim(member_number=member_number))


@pytest.mark.parametrize("amount", ["0", "-100.00", "10000000.01", "12.345", "abc"])
def test_invalid_amounts_are_rejected(amount):
    with pytest.raises(ValidationError):
        ClaimCreate(**valid_claim(total_amount=amount))


def test_future_service_date_is_rejected():
    tomorrow = (datetime.date.today() + datetime.timedelta(days=2)).isoformat()
    with pytest.raises(ValidationError):
        ClaimCreate(**valid_claim(service_date=tomorrow))


def test_service_date_older_than_a_year_is_rejected():
    old = (datetime.date.today() - datetime.timedelta(days=400)).isoformat()
    with pytest.raises(ValidationError):
        ClaimCreate(**valid_claim(service_date=old))


@pytest.mark.parametrize("codes", [[], ["NOT-A-CODE"], ["J06.9", "J06.9"], ["A00"] * 11, ["<script>"]])
def test_invalid_diagnosis_code_lists_are_rejected(codes):
    with pytest.raises(ValidationError):
        ClaimCreate(**valid_claim(diagnosis_codes=codes))


def test_only_kes_currency_is_accepted():
    with pytest.raises(ValidationError):
        ClaimCreate(**valid_claim(currency="USD"))


def test_unknown_status_is_rejected():
    with pytest.raises(ValidationError):
        ClaimStatusUpdate(status="DELETED")


PROVIDER = {
    "name": "Synthetic Lakeside Pharmacy",
    "provider_type": "PHARMACY",
    "registration_number": "SYN-REG-000777",
    "county": "Kisumu",
    "contact_email": "lakeside.ops@example.com",
}


def test_valid_provider_is_accepted():
    assert ProviderCreate(**PROVIDER).provider_type == "PHARMACY"


@pytest.mark.parametrize("field,value", [
    ("contact_email", "someone@gmail.com"),       # real-world domain: synthetic data only
    ("registration_number", "KMPDC-12345"),       # not a synthetic registration number
    ("name", "<img src=x onerror=alert(1)>"),     # markup characters not allowed
    ("name", "A" * 201),                          # too long
    ("provider_type", "SPA"),                     # not an allowed type
])
def test_invalid_provider_fields_are_rejected(field, value):
    with pytest.raises(ValidationError):
        ProviderCreate(**{**PROVIDER, field: value})
