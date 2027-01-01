"""What a Google account shows, from the program GHunt and its Google login."""

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import structlog
from pydantic import BaseModel

from eidolon.core.findings import Confidence, Finding, GoogleFootprint, Severity
from eidolon.sources._http import child_env
from eidolon.sources.base import Tool
from eidolon.sources.inputs import EmailInput


class GHuntOutput(BaseModel):
    found: bool = False
    person_id: str = ""
    name: str = ""
    photo_url: str = ""
    services: list[str] = []
    maps_entries: int = 0
    maps_url: str = ""
    games_name: str = ""
    public_calendar: bool = False


CREDS_PATH = Path.home() / ".malfrats" / "ghunt" / "creds.m"


def _read(answer: dict) -> GHuntOutput:
    """The details in the layout of GHunt 2.3."""
    if "PROFILE_CONTAINER" not in answer:
        raise ValueError("GHunt has a new layout, and this version cannot read it")
    account = answer["PROFILE_CONTAINER"]
    profile, maps = account["profile"], account["maps"]
    photo = profile["profilePhotos"].get("PROFILE") or {}
    entries = sum((maps["stats"] or {}).values())
    contributor = f"https://www.google.com/maps/contrib/{profile['personId']}"
    return GHuntOutput(
        found=True,
        person_id=profile["personId"],
        name=(profile["names"].get("PROFILE") or {}).get("fullname") or "",
        photo_url="" if photo.get("isDefault") else photo.get("url") or "",
        services=(profile["inAppReachability"].get("PROFILE") or {}).get("apps") or [],
        maps_entries=entries,
        maps_url=contributor if entries else "",
        games_name=((account["play_games"] or {}).get("profile") or {}).get(
            "display_name"
        )
        or "",
        public_calendar=bool(account["calendar"]),
    )


def _check(errors: str) -> None:
    """Raise, unless GHunt says that there is no public account."""
    if re.search("target wasn't found|not match a public Google Account", errors):
        return
    if re.search("GHunt(LoginError|InvalidSession|AndroidAppOAuth2Error)", errors):
        raise RuntimeError("the Google login is not valid now: run 'ghunt login'")
    raise RuntimeError(f"GHunt stopped: {(errors.strip() or '-').splitlines()[-1]}")


class Ghunt(Tool[EmailInput, GHuntOutput]):
    name = "ghunt"
    output_schema = GHuntOutput
    timeout_s = 45
    vendor = "google.com"

    def available(self) -> bool:
        return CREDS_PATH.exists()

    def skip_reason(self) -> str:
        return "not checked - no Google login (run: ghunt login)"

    def to_findings(self, out: GHuntOutput) -> list[Finding]:
        if not out.found:
            return []
        return [
            GoogleFootprint(
                dedup_key=f"google:{out.person_id}",
                title=f"Google account: {out.name}" if out.name else "Google account",
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                account_name=out.name,
                **out.model_dump(exclude={"found", "person_id", "name"}),
            )
        ]

    def run_summary(self, out: GHuntOutput) -> str:
        return "Found" if out.found else "Not found"

    def _run(self, inp: EmailInput, log: structlog.stdlib.BoundLogger) -> GHuntOutput:
        with tempfile.TemporaryDirectory() as folder:
            answer = Path(folder) / "answer.json"
            # ghunt has no __main__, so this runs its installed program
            program = str(Path(sys.executable).parent / "ghunt")
            result = subprocess.run(
                [program, "email", "--json", str(answer), inp.email],
                timeout=self.limit_s(),
                env=child_env(),
                capture_output=True,
                text=True,
            )
            text = answer.read_text() if answer.exists() else ""
        if not text:
            _check(result.stderr)
            return GHuntOutput()
        output = _read(json.loads(text))
        log.info("ok", found=output.found)
        return output
