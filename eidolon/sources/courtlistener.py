"""CourtListener — federal court docket search (courtlistener.com).

REST v4 API. Requires a free COURTLISTENER_API_TOKEN. Returns case name, docket
number, court, dates, and nature of suit for a person's name.
"""

import httpx
import structlog
from pydantic import BaseModel

from eidolon import config
from eidolon.sources._http import client
from eidolon.sources.base import Tool
from eidolon.sources.broker_scan import state_to_abbrev

COURTLISTENER_URL = "https://www.courtlistener.com/api/rest/v4/search/"


def _name_in_case(name: str, case_name: str) -> bool:
    """Whether every token of the target name appears in the case name.

    CourtListener's ``q`` is full-text, so a bare name query also returns cases
    where the name appears only in docket text or as an attorney (e.g. an
    unrelated securities case). Requiring the name tokens in the *case name*
    drops those non-party matches. It does NOT confirm identity — a namesake
    with the same name still passes — so survivors are surfaced as unverified.
    """
    tokens = [t for t in name.lower().split() if len(t) > 1]
    if not tokens:
        return False
    low = case_name.lower()
    return all(t in low for t in tokens)


class CourtCase(BaseModel):
    case_name: str
    docket_number: str
    court: str
    date_filed: str
    date_terminated: str | None = None
    nature_of_suit: str = ""
    cause: str = ""
    source_url: str = ""


class CourtListenerInput(BaseModel):
    name: str
    state: str | None = None


class CourtListenerOutput(BaseModel):
    cases: list[CourtCase] = []
    count: int = 0


#: the federal districts of each state with more than one
_DISTRICTS = {
    "al": "nms",
    "ar": "ew",
    "ca": "necs",
    "fl": "nms",
    "ga": "nms",
    "ia": "ns",
    "il": "ncs",
    "in": "ns",
    "ky": "ew",
    "la": "emw",
    "mi": "ew",
    "mo": "ew",
    "ms": "ns",
    "nc": "emw",
    "ny": "nsew",
    "oh": "ns",
    "ok": "new",
    "pa": "emw",
    "tn": "emw",
    "tx": "nsew",
    "va": "ew",
    "wa": "ew",
    "wi": "ew",
    "wv": "ns",
}


def federal_courts(state: str) -> str:
    """The IDs of the district and bankruptcy courts of a state.

    The plain state code is a state court, which has no federal cases.
    """
    code = state_to_abbrev(state)
    courts = [f"{code}{d}{kind}" for d in _DISTRICTS.get(code, ("",)) for kind in "db"]
    return " ".join("nebraskab" if c == "neb" else c for c in courts)


class CourtListener(Tool[CourtListenerInput, CourtListenerOutput]):
    name = "courtlistener"
    requires = ["COURTLISTENER_API_TOKEN"]
    input_type = "name"
    input_schema = CourtListenerInput
    output_schema = CourtListenerOutput
    vendor = "www.courtlistener.com"

    def available(self) -> bool:
        return bool(config.get("COURTLISTENER_API_TOKEN"))

    def _input_value(self, inp: CourtListenerInput) -> str:
        return inp.name

    def _run(
        self, inp: CourtListenerInput, log: structlog.stdlib.BoundLogger
    ) -> CourtListenerOutput:
        token = config.get("COURTLISTENER_API_TOKEN")
        params: dict[str, str] = {
            "q": f'"{inp.name}"',
            "type": "r",
            "order_by": "score desc",
            "page_size": "10",
        }
        if inp.state:
            params["court"] = federal_courts(inp.state)

        with client(
            timeout=httpx.Timeout(connect=5.0, read=30.0, write=30.0, pool=10.0)
        ) as http:
            resp = http.get(
                COURTLISTENER_URL,
                params=params,
                headers={"Authorization": f"Token {token}"},
            )
        resp.raise_for_status()
        results = resp.json().get("results", [])

        cases = [
            case
            for item in results
            if _name_in_case(
                inp.name,
                item.get("caseName") or item.get("case_name") or "",
            )
            for case in [_to_case(item)]
        ]
        log.info("ok", cases=len(cases), raw=len(results))
        return CourtListenerOutput(cases=cases, count=len(cases))


def _to_case(item: dict) -> CourtCase:
    return CourtCase(
        case_name=item.get("caseName") or item.get("case_name") or "",
        docket_number=item.get("docketNumber") or item.get("docket_number") or "",
        court=item.get("court") or item.get("court_id") or "",
        date_filed=item.get("dateFiled") or item.get("date_filed") or "",
        date_terminated=item.get("dateTerminated") or item.get("date_terminated"),
        nature_of_suit=item.get("suitNature") or item.get("nature_of_suit") or "",
        cause=item.get("cause") or "",
        source_url=(
            f"https://www.courtlistener.com{item['absolute_url']}"
            if item.get("absolute_url")
            else ""
        ),
    )
