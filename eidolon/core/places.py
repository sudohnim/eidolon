"""US states, places in a text, and whether two places are the same area."""

from __future__ import annotations

import re
from bisect import bisect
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
#: only in Queens does an address name the neighborhood as its city
_IN_QUEENS = frozenset(
    "arverne|astoria|bayside|breezy point|cambria heights|college point|corona|"
    "east elmhurst|elmhurst|far rockaway|flushing|forest hills|fresh meadows|"
    "glen oaks|glendale|hollis|howard beach|jackson heights|jamaica|kew gardens|"
    "little neck|long island city|maspeth|middle village|oakland gardens|"
    "ozone park|queens village|rego park|richmond hill|ridgewood|rockaway park|"
    "rosedale|saint albans|south ozone park|south richmond hill|"
    "springfield gardens|sunnyside|whitestone|woodhaven|woodside".split("|")
)


def state_code(state: str) -> str:
    """The two letters of a US state, "" for a region of another country."""
    words = re.sub(r"[^a-z ]", "", " ".join(state.lower().split()))
    words = words.removesuffix(" state")
    code = words.replace(" ", "")
    return STATES.get(words) or (code if code in STATES.values() else "")


#: the first three digits of a ZIP code, and the state from there on
_ZIPS = re.findall(
    r"(\d{3})([a-z]*)",
    "000 005ny 006pr 008 009pr 010ma 028ri 030nh 039me 050vt 055ma 056vt 060ct 070nj "
    "090 100ny 150pa 197de 200dc 201va 202dc 206md 220va 247wv 270nc 290sc 300ga 320fl "
    "340 341fl 350al 370tn 386ms 398ga 400ky 430oh 460in 480mi 500ia 530wi 550mn 569 "
    "570sd 580nd 590mt 600il 630mo 660ks 680ne 700la 716ar 730ok 733tx 734ok 750tx "
    "800co 820wy 832id 840ut 850az 870nm 885tx 889nv 900ca 962 967hi 969 970or 980wa "
    "995ak",
)


def zip_state(zip_code: str) -> str:
    """The code of the state of a ZIP code. A few ZIP codes cross a border."""
    at = bisect(_ZIPS, (zip_code[:3], "zz")) - 1
    return _ZIPS[at][1] if zip_code else ""


def similar_states(text: str) -> list[str]:
    """The states that a wrong or a short name can mean."""
    text = text.strip(" .").lower()
    names = [n for n in STATES if len(text) > 2 and n.startswith(text)]
    # with a lower limit, "Kansai" is Kansas
    names = names or get_close_matches(text, STATES, n=1, cutoff=0.85)
    return [n.title() for n in names]


def borough(city: str) -> str:
    """The borough of a city in an address, "new york" for all five, or ""."""
    name = city.strip().lower()
    if name in WHOLE_CITY:
        return "new york"
    if name in _IN_QUEENS:
        return "queens"
    return name.removeprefix("the ") if name in BOROUGHS else ""


def place_names(city: str, state: str) -> list[str]:
    """The ways a profile can write this city or state."""
    code = state_code(state)
    name = next((n for n, c in STATES.items() if c == code), state.strip().lower())
    places = [city.strip().lower(), name]
    if area := borough(city):
        places += [area, "new york", "nyc"]
    return list(dict.fromkeys(p for p in places if p))


def in_area(city: str, zip_code: str, near_city: str, near_zip: str = "") -> bool:
    """Whether a record's city and zip code are in the area the user gave."""
    if near_zip and zip_code[:5] == near_zip[:5]:
        return True
    near, here = near_city.strip().lower(), city.strip().lower()
    if not near or here == near:
        return bool(near)
    if not (area := borough(near)):
        return False
    if zip_code.startswith(BOROUGH_ZIPS[area]):
        return True
    return borough(here) in (BOROUGHS if area == "new york" else (area,))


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
