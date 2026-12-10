"""Server-side form rules: same as the app's lib/core/validators.dart."""

import pytest
from pydantic import ValidationError

from app.core.field_rules import normalize_phone
from app.schemas.auth import PatientRegisterRequest


def make(**kw):
    data = dict(email="parent@gmail.com", password="abc12345", parent_name="Ahmad Ali", phone="03001234567")
    data.update(kw)
    return PatientRegisterRequest(**data)


def test_valid_register_is_cleaned():
    req = make(parent_name="  Sana   Ahmed ", phone="+923001234567")
    assert req.parent_name == "Sana Ahmed"
    assert req.phone == "03001234567"


@pytest.mark.parametrize("name", ["Ali.", "Ali2", "A", "Ali@Khan", "--", "a" * 62])
def test_bad_names_rejected(name):
    with pytest.raises(ValidationError):
        make(parent_name=name)


@pytest.mark.parametrize("name", ["احمد علی", "D'Souza", "Abdul-Rehman"])
def test_good_names_accepted(name):
    assert make(parent_name=name).parent_name == name


@pytest.mark.parametrize("phone", ["0300123456", "030012345678", "0421234567", "0300abc4567"])
def test_bad_phones_rejected(phone):
    with pytest.raises(ValidationError):
        make(phone=phone)


def test_empty_phone_is_optional():
    assert make(phone="").phone is None


@pytest.mark.parametrize("pw", ["abc123", "abcdefgh", "12345678", "abc 12345", "a1" * 33])
def test_bad_passwords_rejected(pw):
    with pytest.raises(ValidationError):
        make(password=pw)


def test_normalize_phone_forms():
    assert normalize_phone("923001234567") == "03001234567"
    assert normalize_phone("0300-1234567") == "03001234567"
    assert normalize_phone("12345") is None


@pytest.mark.parametrize("email", ["abdullah@gm.com", "abdullah@yahoo.com", "abc@gmail.com", "abdul..lah@gmail.com"])
def test_register_needs_full_gmail(email):
    with pytest.raises(ValidationError):
        make(email=email)


def test_gmail_is_cleaned():
    assert make(email=" Abdullah.Jamil@Gmail.com").email == "abdullah.jamil@gmail.com"
