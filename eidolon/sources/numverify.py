"""Numverify: the carrier and the line type of a phone number today.

The free plan has 100 requests in a month. The request always uses HTTPS.
"""

import httpx
import structlog
from pydantic import BaseModel

from eidolon import config
from eidolon.sources._http import client
from eidolon.sources.base import SourceLocked, Tool
from eidolon.sources.inputs import PhoneInput

NUMVERIFY_URL = "https://apilayer.net/api/validate"


_ERRORS = {
    104: "the requests of this month are used",
    105: "the plan of your key does not permit HTTPS",
}


class NumverifyOutput(BaseModel):
    valid: bool = False
    carrier: str = ""
    line_type: str = ""
    location: str = ""


class Numverify(Tool[PhoneInput, NumverifyOutput]):
    name = "numverify"
    requires = ["NUMVERIFY_API_KEY"]
    output_schema = NumverifyOutput
    vendor = "apilayer.net"

    def _run(
        self, inp: PhoneInput, log: structlog.stdlib.BoundLogger
    ) -> NumverifyOutput:
        with client(
            timeout=httpx.Timeout(connect=5.0, read=30.0, write=30.0, pool=10.0)
        ) as http:
            resp = http.get(
                NUMVERIFY_URL,
                params={
                    "access_key": config.get("NUMVERIFY_API_KEY"),
                    "number": inp.phone,
                    "country_code": "",
                    "format": "1",
                },
            )
        resp.raise_for_status()
        data = resp.json()

        if code := (data.get("error") or {}).get("code"):
            if code in (101, 102):  # a bad key, or an account that is not active
                raise SourceLocked({"NUMVERIFY_API_KEY": "rejected"})
            raise RuntimeError(_ERRORS.get(code, f"error {code}"))

        return NumverifyOutput(
            valid=bool(data.get("valid")),
            carrier=data.get("carrier") or "",
            line_type=(data.get("line_type") or "").replace("_", "-"),
            location=data.get("location") or "",
        )
