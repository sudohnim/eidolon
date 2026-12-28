"""What a phone number says: the offline library, then Numverify with a key."""

import structlog

from eidolon.core.findings import Finding, PhoneIntel, Severity
from eidolon.core.logging import get_logger
from eidolon.sources.base import Tool, ask
from eidolon.sources.inputs import PhoneInput
from eidolon.sources.libphonenumber import Libphonenumber, PhoneLookupOutput
from eidolon.sources.numverify import Numverify, NumverifyOutput


class PhoneLookup(Tool[PhoneInput, PhoneLookupOutput]):
    name = "phone_lookup"
    output_schema = PhoneLookupOutput
    #: the library; Numverify adds its host
    vendor = "offline"

    def run(self, inp: PhoneInput) -> PhoneLookupOutput:
        # each of the two parts has its own test fixture
        return self._run(inp, get_logger(f"eidolon.sources.{self.name}"))

    def _run(
        self, inp: PhoneInput, log: structlog.stdlib.BoundLogger
    ) -> PhoneLookupOutput:
        out = Libphonenumber().run(inp)
        result = ask(Numverify(), inp)
        self.locked_keys = result.locked_keys
        if result.status == "error":
            self.incomplete = result.detail or ""
        live = result.output
        if not isinstance(live, NumverifyOutput) or not live.valid:
            return out
        fields = {"line_type", "carrier", "location"}
        newer = {k: v for k, v in live.model_dump(include=fields).items() if v}
        return out.model_copy(update=newer)

    def to_findings(self, out: PhoneLookupOutput) -> list[Finding]:
        return [
            PhoneIntel(
                dedup_key=f"phone:{out.phone}",
                title=out.phone,
                severity=Severity.LOW,
                **out.model_dump(),
            )
        ]

    def run_summary(self, out: PhoneLookupOutput) -> str:
        facts = (f"{out.line_type} number", out.location, out.carrier)
        return ", ".join(filter(None, facts))
