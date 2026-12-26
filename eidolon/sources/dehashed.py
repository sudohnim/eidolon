"""DeHashed breach record tool.

DeHashed returns actual breach record contents — plaintext passwords, hashed
passwords, usernames, addresses, and phone numbers — not just metadata like HIBP.

Complements HIBP:
  HIBP  → "you were in Adobe 2013, password class exposed"
  DeHashed → "here is the MD5 hash / plaintext password from that record"

Also surfaces physical data (addresses, phones) found inside breach dumps,
which fills the gap when broker scanning returns nothing.

Auth: API key in `Dehashed-Api-Key` header (v2 API — no longer HTTP Basic).
Requires: DEHASHED_API_KEY in .env (DEHASHED_EMAIL no longer needed for v2).
Skips gracefully if key is missing.
"""

import hashlib
from itertools import zip_longest

import httpx
import structlog
from pydantic import BaseModel, SecretStr

from eidolon import config
from eidolon.core.findings import Credential, Finding, Severity
from eidolon.sources._http import client
from eidolon.sources.base import Tool
from eidolon.sources.inputs import EmailInput


class DehashedEntry(BaseModel):
    database_name: str = ""
    email: str = ""
    username: str = ""
    password: str = ""  # plaintext — present in some older breaches
    hashed_password: str = ""  # MD5 / SHA-1 / bcrypt etc.
    phone: str = ""
    name: str = ""
    address: str = ""


class DehashedOutput(BaseModel):
    entries: list[DehashedEntry] = []  # up to 50 records returned


DEHASHED_URL = "https://api.dehashed.com/v2/search"


def hash_type(h: str) -> str:
    """Best-guess hash algorithm from length/prefix."""
    if not h:
        return ""
    h = h.strip()
    if h.startswith("$2") and len(h) == 60:
        return "bcrypt"
    if h.startswith("$pbkdf2"):
        return "pbkdf2"
    if len(h) == 32:
        return "MD5"
    if len(h) == 40:
        return "SHA-1"
    if len(h) == 64:
        return "SHA-256"
    if len(h) == 128:
        return "SHA-512"
    return "unknown"


#: each value of a list is a fact of its own, also a second password
_FIELDS = ("username", "password", "hashed_password", "phone", "name", "address")


def _values(hit: dict, field: str) -> list[str]:
    """A field is a list in the answer, or one text in an older record."""
    value = hit.get(field) or []
    return [str(v) for v in (value if isinstance(value, list) else [value]) if v]


def _mailbox_key(email: str) -> tuple[str, str]:
    """(local, domain) normalized to identify the same mailbox.

    DeHashed matches loosely on the local-part, so an ``email:X`` search returns
    records for OTHER domains that share the local-part (different people). We
    normalize so only the same mailbox compares equal: subaddress (+tag) is
    stripped everywhere; Gmail additionally ignores dots and googlemail == gmail.
    """
    email = (email or "").strip().lower()
    if "@" not in email:
        return (email, "")
    local, _, domain = email.partition("@")
    local = local.split("+", 1)[0]  # drop +alias (same inbox)
    if domain in ("gmail.com", "googlemail.com"):
        local = local.replace(".", "")  # Gmail ignores dots
        domain = "gmail.com"
    return (local, domain)


def same_mailbox(a: str, b: str) -> bool:
    """True if two addresses are the same mailbox (Gmail dot/+alias aware)."""
    return bool(a) and bool(b) and _mailbox_key(a) == _mailbox_key(b)


class Dehashed(Tool[EmailInput, DehashedOutput]):
    name = "dehashed"
    requires = ["DEHASHED_API_KEY"]
    output_schema = DehashedOutput
    vendor = "api.dehashed.com"

    def to_findings(self, out: DehashedOutput) -> list[Finding]:
        """One Credential per leaked record, with a key that stays the same in
        later scans. Passwords and hashes are masked in every file."""
        findings: list[Finding] = []
        used: set[str] = set()
        for e in out.entries:
            db = e.database_name or "Unknown source"
            secret_part = "nosec"
            if secret := e.password or e.hashed_password:
                # too short to confirm a guess of the password
                mark = hashlib.sha256(secret.encode("utf-8")).hexdigest()[:4]
                secret_part = f"{'pw' if e.password else 'hash'}:{mark}"
            key = f"credential:{db}:{e.email}:{e.username}:{secret_part}"
            if key in used:
                key += f":{e.phone or e.address}"
            used.add(key)
            findings.append(
                Credential(
                    dedup_key=key,
                    title=f"Leaked record in {db}",
                    severity=(
                        Severity.CRITICAL
                        if e.password
                        else Severity.HIGH if e.hashed_password else Severity.MEDIUM
                    ),
                    username=e.username,
                    email=e.email,
                    password=SecretStr(e.password) if e.password else None,
                    password_hash=e.hashed_password,
                    hash_algo=(
                        hash_type(e.hashed_password) if e.hashed_password else ""
                    ),
                    source_breach=db,
                    address=e.address,
                    phone=e.phone,
                )
            )
        return findings

    def run_summary(self, out: DehashedOutput) -> str:
        if not out.entries:
            return ""
        plain = sum(bool(e.password) for e in out.entries)
        hashed = sum(bool(e.hashed_password) for e in out.entries)
        return (
            f"{len(out.entries)} records - {plain} plaintext, {hashed} hashed passwords"
        )

    def _run(
        self, inp: EmailInput, log: structlog.stdlib.BoundLogger
    ) -> DehashedOutput:
        email = inp.email
        dh_key = config.get("DEHASHED_API_KEY")

        with client(
            timeout=httpx.Timeout(connect=5.0, read=30.0, write=30.0, pool=10.0)
        ) as http:
            resp = http.post(
                DEHASHED_URL,
                json={"query": f"email:{email}", "size": 50, "de_dupe": True},
                headers={
                    "Dehashed-Api-Key": dh_key,
                    "Content-Type": "application/json",
                },
            )

        if not resp.is_success:
            log.error("http error", status=resp.status_code, body=resp.text[:500])
        resp.raise_for_status()
        raw = resp.json()

        entries: list[DehashedEntry] = []

        dropped = 0
        for hit in raw.get("entries") or []:
            # it matches loosely on the part before the "@": another person
            mine = [e for e in _values(hit, "email") if same_mailbox(e, email)]
            if not mine:
                dropped += 1
                continue
            columns = [_values(hit, field) for field in _FIELDS]
            for row in zip_longest(*columns, fillvalue="") if any(columns) else [()]:
                entries.append(
                    DehashedEntry(
                        database_name=", ".join(_values(hit, "database_name")),
                        email=mine[0],
                        **dict(zip(_FIELDS, row)),
                    )
                )

        read = len(raw.get("entries") or [])
        self._note_missing(raw.get("total") or 0, read, "records")
        log.info("ok", total=len(entries), dropped_other_mailbox=dropped)
        return DehashedOutput(entries=entries)
