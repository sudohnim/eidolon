"""One form for each phone number: "+14155550100"."""

from __future__ import annotations

import re

import phonenumbers

#: a number without a country code is a number of the USA
_HOME = "US"


def _e164(number: phonenumbers.PhoneNumber) -> str:
    return phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.E164)


def e164(text: str) -> str:
    """The number with its country code, or "" if no phone can have it."""
    try:
        number = phonenumbers.parse(text, _HOME)
    except phonenumbers.NumberParseException:
        return ""
    return _e164(number) if phonenumbers.is_valid_number(number) else ""


def numbers_in(text: str) -> dict[str, str]:
    """The phone numbers in a text -> how the text writes them."""
    found = phonenumbers.PhoneNumberMatcher(text, _HOME)
    # digits alone can be the id of a user
    return {_e164(m.number): m.raw_string for m in found if not m.raw_string.isdigit()}


def shows(text: str, number: str) -> bool:
    """Whether a text has this number, in any form."""
    parsed = phonenumbers.parse(number)
    gap = r"[\s().\-/]*"
    digits = gap.join(str(parsed.national_number))
    code = rf"(?:\+?{parsed.country_code}{gap})?0?{gap}"
    return bool(re.search(rf"(?<!\d){code}{digits}(?!\d)", text))
