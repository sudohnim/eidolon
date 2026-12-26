"""Fixed texts of the report, and functions that clean a leaked record."""

from __future__ import annotations

import re


def _clean_cred_username(u: str) -> str:
    """DeHashed packs multiple values into one field; keep the first real one."""
    u = (u or "").split(",")[0].strip()
    return "" if len(u) < 3 or u.isdigit() else u


def _clean_cred_address(a: str) -> str:
    """Show only real addresses (street number present)."""
    a = (a or "").strip()
    return a if (len(a) >= 6 and re.search(r"\d", a)) else ""


def _clean_cred_hash(h: str) -> tuple[str, str]:
    """DeHashed formats hashes as 'hash:salt||ALGO' — split out hash + algo."""
    from eidolon.sources.dehashed import hash_type

    raw = (h or "").split("||")[0].split(":")[0].strip()
    if "||" in (h or ""):
        algo = h.rsplit("||", 1)[-1].strip().strip("|").strip()
    else:
        algo = hash_type(raw)
    return raw, algo


# ── Static framing (identical strings in every renderer) ─────────────────────

TRAINING_PILE_INTRO = (
    "Common Crawl is a free public copy of the web. Many AI companies use it to train "
    "their models. These pages of yours are in it. This does not prove that an AI "
    "model used them."
)

TRAINING_PILE_OPT_OUT_STEPS = [
    "Register your content with Spawning's **Do Not Train** registry at "
    "<https://haveibeentrained.com> (spawning.ai) so participating AI "
    "trainers skip it.",
    "Add an **ai.txt** file to your site (and robots rules) to signal that "
    "AI crawlers should not collect your pages going forward.",
]

TRAINING_PILE_OPT_OUT_NOTE = (
    "_Opting out only affects future crawls. It cannot remove content "
    "already in existing archives or datasets._"
)

LOCKED_INTRO = (
    "THIS REPORT IS INCOMPLETE. We did not search the places below, so we do not know "
    "what they show about you. Each one needs its own account or paid plan. To include "
    "it, get a key there, add the key to the .env file and scan again."
)

HOSTS_INTRO = (
    "Each CVE comes from a product version. It is possible, not confirmed: a vendor "
    "can patch a flaw and keep the version number. A host without CVEs is not proven "
    "safe."
)

THREAT_INTRO = "What a stranger could try with the data that is already public."
