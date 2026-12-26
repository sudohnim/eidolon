"""How sure the scan is that a finding is about the target."""

import hashlib
import re

from eidolon.core.findings import Confidence, Finding, confidence_rank
from eidolon.core.names import given_names, guess_username, name_words
from eidolon.core.phones import shows
from eidolon.core.places import state_code
from eidolon.core.state import ScanState, Selector

#: values of a country field that do not place a person outside the US
_NOT_ABROAD = {
    "us",
    "usa",
    "united states",
    "united states of america",
    "none",
    "null",
    "unknown",
}


def _identity_proof(finding: Finding, inputs: list[Selector]) -> Confidence | None:
    """Confidence from a profile that shows the target's own email, phone or
    name. This replaces the cap of a guessed username."""
    profile = finding.payload.get("profile")
    if not profile:
        return None
    text = " ".join(str(v) for v in profile.values()).lower()
    best = None
    for sel in inputs:
        value = sel.value.lower()
        if sel.kind == "email" and re.search(rf"(?<![\w.+-]){re.escape(value)}", text):
            return Confidence.CONFIRMED
        # some sites show the Gravatar hash of the account's email
        if sel.kind == "email" and hashlib.md5(value.encode()).hexdigest() in text:
            return Confidence.CONFIRMED
        if sel.kind == "phone" and shows(text, value):
            return Confidence.CONFIRMED
        first, _, rest = value.partition(" ")
        forms = "|".join(map(re.escape, given_names(first)))
        if (
            sel.kind == "name"
            and rest
            and re.search(rf"\b({re.escape(first)}|{forms}) {re.escape(rest)}\b", text)
        ):
            # the scan searched this name, so the same name proves little
            guessed = re.sub(r"\s", "", finding.selector.lower()) == re.sub(
                r"\s", "", value
            )
            best = None if guessed else Confidence.PROBABLE
    return best


def _other_person_sign(profile: dict, name: str, in_us: bool) -> str:
    """What on the profile speaks against the target, or ""."""
    country = str(profile.get("country") or "").strip()
    if in_us and len(country) > 1 and country.lower() not in _NOT_ABROAD:
        return f"country {country}"
    shown, wanted = str(profile.get("fullname") or ""), name_words(name)
    words = name_words(shown)
    if len(words) < 2 or len(wanted) < 2:
        return ""
    # a nickname with the same last name can be the target
    first, last = wanted[0], wanted[-1]
    if any(w.startswith(first) for w in words) and not {last, last[0]} & set(words):
        return f"name {shown}"
    return ""


def _apply_selector_confidence(
    state: ScanState, findings: list
) -> tuple[list, list[Selector]]:
    """Cap every finding at the confidence of the selector that produced it, and
    register any selector the scan derived along the way.

    Entity resolution's load-bearing rule: a finding cannot be more certain than
    the identifier it was found through. A username guessed from an email
    local-part is a hypothesis, so hits found through it stay UNVERIFIED no
    matter how confidently the source reports them - that is what keeps a
    namesake's accounts out of the target's profile.
    """
    known = {sel.value.lower(): sel for sel in state.selectors}
    derived: list[Selector] = []
    out: list[Finding] = []
    inputs = [sel for sel in state.selectors if sel.origin == "input"]
    name = next((sel.value for sel in inputs if sel.kind == "name"), "")
    in_us = bool(state_code(state.location_state or ""))
    lived = {p.strip().lower() for x in state.known.past_places for p in x.split(",")}
    for f in findings:
        if not f.selector:
            out.append(f)
            continue
        value = f.selector.lower()
        sel = known.get(value)
        if sel is None:
            # first sighting of a selector the scan derived rather than was given
            parent = next(
                (i for i in inputs if guess_username(i.kind, i.value).lower() == value),
                None,
            )
            sel = Selector(
                kind="username" if parent else "other",
                value=f.selector,
                origin="derived",
                derived_from=parent.value if parent else "",
                derivation=f"a guess from the {parent.kind}" if parent else "",
                confidence=Confidence.UNVERIFIED,
            )
            known[value] = sel
            derived.append(sel)
        level = f.confidence
        if sel.kind == "username" and sel.confidence in (
            Confidence.CONFIRMED,
            Confidence.PROBABLE,
        ):
            level = max(level, Confidence.POSSIBLE, key=confidence_rank)
        capped = min(level, sel.confidence, key=confidence_rank)
        level = max(capped, _identity_proof(f, inputs) or capped, key=confidence_rank)
        profile = dict(f.payload.get("profile") or {})
        if str(profile.get("country") or "").lower() in lived:
            profile.pop("country")
        sign = f.payload.get("other_person") or _other_person_sign(profile, name, in_us)
        # only a guessed username leads to other people
        payload = f.payload
        if sign and confidence_rank(level) <= confidence_rank(Confidence.POSSIBLE):
            level, payload = Confidence.UNVERIFIED, {**payload, "other_person": sign}
        out.append(f.model_copy(update={"confidence": level, "payload": payload}))
    return out, derived
