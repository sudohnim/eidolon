"""What Google's phone number library knows about a number, without a request."""

import phonenumbers
import structlog
from phonenumbers import PhoneNumberType
from pydantic import BaseModel

from eidolon.sources.base import Tool
from eidolon.sources.inputs import PhoneInput

_LINE_TYPES = {
    PhoneNumberType.MOBILE: "mobile",
    PhoneNumberType.FIXED_LINE: "landline",
    # the numbers of the USA do not tell the two apart
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "mobile or landline",
    PhoneNumberType.VOIP: "voip",
    PhoneNumberType.TOLL_FREE: "toll-free",
    PhoneNumberType.PREMIUM_RATE: "premium-rate",
}


class PhoneLookupOutput(BaseModel):
    phone: str = ""
    line_type: str = "unknown"
    #: the company that got the number first
    carrier: str = ""
    country_code: str = ""
    location: str = ""
    timezones: list[str] = []


class Libphonenumber(Tool[PhoneInput, PhoneLookupOutput]):
    name = "libphonenumber"
    output_schema = PhoneLookupOutput

    def _run(
        self, inp: PhoneInput, log: structlog.stdlib.BoundLogger
    ) -> PhoneLookupOutput:
        # these load all prefixes of the world
        from phonenumbers import carrier, geocoder, timezone

        number = phonenumbers.parse(inp.phone)
        return PhoneLookupOutput(
            phone=inp.phone,
            line_type=_LINE_TYPES.get(phonenumbers.number_type(number), "unknown"),
            carrier=carrier.name_for_number(number, "en"),
            country_code=phonenumbers.region_code_for_number(number) or "",
            location=geocoder.description_for_number(number, "en"),
            timezones=list(timezone.time_zones_for_number(number)),
        )
