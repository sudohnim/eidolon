"""US states, places in a text, and whether two places are the same area."""

from __future__ import annotations

import re
from difflib import get_close_matches
from typing import Iterable

#: name -> code
STATES = {
    "alabama": "al",
    "alaska": "ak",
    "arizona": "az",
    "arkansas": "ar",
    "california": "ca",
    "colorado": "co",
    "connecticut": "ct",
    "delaware": "de",
    "florida": "fl",
    "georgia": "ga",
    "hawaii": "hi",
    "idaho": "id",
    "illinois": "il",
    "indiana": "in",
    "iowa": "ia",
    "kansas": "ks",
    "kentucky": "ky",
    "louisiana": "la",
    "maine": "me",
    "maryland": "md",
    "massachusetts": "ma",
    "michigan": "mi",
    "minnesota": "mn",
    "mississippi": "ms",
    "missouri": "mo",
    "montana": "mt",
    "nebraska": "ne",
    "nevada": "nv",
    "new hampshire": "nh",
    "new jersey": "nj",
    "new mexico": "nm",
    "new york": "ny",
    "north carolina": "nc",
    "north dakota": "nd",
    "ohio": "oh",
    "oklahoma": "ok",
    "oregon": "or",
    "pennsylvania": "pa",
    "rhode island": "ri",
    "south carolina": "sc",
    "south dakota": "sd",
    "tennessee": "tn",
    "texas": "tx",
    "utah": "ut",
    "vermont": "vt",
    "virginia": "va",
    "washington": "wa",
    "west virginia": "wv",
    "wisconsin": "wi",
    "wyoming": "wy",
    "district of columbia": "dc",
    "washington dc": "dc",
    "puerto rico": "pr",
}

#: a borough has many post office cities, but its own zip codes
BOROUGH_ZIPS = {
    # the other 110 zip codes are in Nassau County
    "queens": ("11004", "11005", "111", "113", "114", "116"),
    "brooklyn": ("112",),
    "manhattan": ("100", "101", "102"),
    "bronx": ("104",),
    "the bronx": ("104",),
    "staten island": ("103",),
}

_ALL_ZIPS = tuple(z for zips in BOROUGH_ZIPS.values() for z in zips)
#: these names mean the five boroughs together
WHOLE_CITY = ("new york", "new york city", "nyc")
BOROUGH_ZIPS |= dict.fromkeys(WHOLE_CITY, _ALL_ZIPS)

BOROUGHS = frozenset(BOROUGH_ZIPS)


def state_code(state: str) -> str:
    """The two letters of a US state, "" for a region of another country."""
    words = re.sub(r"[^a-z ]", "", " ".join(state.lower().split()))
    words = words.removesuffix(" state")
    code = words.replace(" ", "")
    return STATES.get(words) or (code if code in STATES.values() else "")


def similar_states(text: str) -> list[str]:
    """The states that a wrong or a short name can mean."""
    text = text.strip(" .").lower()
    names = [n for n in STATES if len(text) > 2 and n.startswith(text)]
    # with a lower limit, "Kansai" is Kansas
    names = names or get_close_matches(text, STATES, n=1, cutoff=0.85)
    return [n.title() for n in names]


def place_names(city: str, state: str) -> list[str]:
    """The ways a profile can write this city or state."""
    code = state_code(state)
    name = next((n for n, c in STATES.items() if c == code), state.strip().lower())
    places = [city.strip().lower(), name]
    if places[0] in BOROUGHS:
        places += ["new york", "nyc"]
    return list(dict.fromkeys(p for p in places if p))


def in_area(city: str, zip_code: str, near_city: str, near_zip: str = "") -> bool:
    """Whether a record's city and zip code are in the area the user gave."""
    if near_zip and zip_code[:5] == near_zip[:5]:
        return True
    near = near_city.strip().lower()
    if not near:
        return False
    if near in WHOLE_CITY and city.strip().lower() in BOROUGHS:
        return True
    return city.strip().lower() == near or zip_code.startswith(
        BOROUGH_ZIPS.get(near, ("none",))
    )


#: places that people write without a state, and the state of each US city
_ALONE = {
    "boston": "ma",
    "chicago": "il",
    "los angeles": "ca",
    "san francisco": "ca",
    "san diego": "ca",
    "san jose": "ca",
    "bay area": "ca",
    "silicon valley": "ca",
    "seattle": "wa",
    "houston": "tx",
    "dallas": "tx",
    "austin": "tx",
    "philadelphia": "pa",
    "pittsburgh": "pa",
    "atlanta": "ga",
    "miami": "fl",
    "denver": "co",
    "phoenix": "az",
    "detroit": "mi",
    "minneapolis": "mn",
    "las vegas": "nv",
    "new york": "ny",
    "nyc": "ny",
    "brooklyn": "ny",
    "manhattan": "ny",
    **dict.fromkeys(
        "vietnam|viet nam|hanoi|ha noi|ho chi minh|saigon|china|beijing|shanghai|"
        "hong kong|taiwan|japan|tokyo|korea|seoul|singapore|malaysia|indonesia|"
        "philippines|thailand|india|pakistan|bangladesh|australia|sydney|melbourne|"
        "new zealand|canada|toronto|vancouver|montreal|united kingdom|uk|england|"
        "london|scotland|ireland|france|paris|germany|berlin|netherlands|belgium|"
        "switzerland|austria|italy|spain|portugal|sweden|norway|denmark|finland|"
        "poland|ukraine|russia|turkey|israel|egypt|nigeria|kenya|south africa|"
        "mexico|brazil|argentina|chile|colombia|peru".split("|"),
        "",
    ),
}
#: "Boston, MA", but not the "in" of a sentence
_CITY_CODE = re.compile(
    r"((?:St\. )?(?:[A-Z][\w'-]+ ){0,2}[A-Z][\w'-]+), ?([A-Z]{2})\b"
)
#: a school or a street has the name of a state, but is not there
_BEFORE = r"(?<!university of )(?<!bank of )(?<!george )"
_AFTER = r"(?! (?:university|college|state|institute|avenue|ave|street|st|times)\b)"


def _any(names: Iterable[str]) -> str:
    # the longest first: "west virginia" before "virginia"
    longest = sorted(names, key=len, reverse=True)
    return rf"\b({'|'.join(map(re.escape, longest))})\b"


def places_in(
    text: str, alone: bool = False, last_name: str = ""
) -> list[tuple[int, str, str]]:
    """(position, the words, the state code) of each place, in text order.

    With ``alone``, a city or a country without a state counts too: only a
    location field is that clear.
    """
    codes = set(STATES.values())
    found = [
        (m.start(), m[0], m[2].lower())
        for m in _CITY_CODE.finditer(text)
        # "Jane Doe, MD" is a doctor
        if m[2].lower() in codes and m[1].split()[-1].lower() != last_name.lower()
    ]
    found += [
        (m.start(), m[0], STATES[m[0].lower()])
        for m in re.finditer(_BEFORE + _any(STATES) + _AFTER, text, re.I)
    ]
    if alone:
        found += [
            (m.start(), m[0], _ALONE[m[0].lower()])
            for m in re.finditer(_any(_ALONE), text, re.I)
        ]
    return sorted(found)
