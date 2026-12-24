"""Decide if two places are the same area, with New York's boroughs."""

from __future__ import annotations

#: a borough has many post office cities, but its own zip codes
BOROUGH_ZIPS = {
    # the other 110 zip codes are in Nassau County
    "queens": ("11004", "11005", "111", "113", "114", "116"),
    "brooklyn": ("112",),
    "manhattan": ("100", "101", "102"),
    "new york": ("100", "101", "102"),
    "bronx": ("104",),
    "the bronx": ("104",),
    "staten island": ("103",),
}

BOROUGHS = frozenset(BOROUGH_ZIPS)


def in_area(city: str, zip_code: str, near_city: str, near_zip: str = "") -> bool:
    """Whether a record's city and zip code are in the area the user gave."""
    if near_zip and zip_code[:5] == near_zip[:5]:
        return True
    near = near_city.strip().lower()
    if not near:
        return False
    return city.strip().lower() == near or zip_code.startswith(
        BOROUGH_ZIPS.get(near, ("none",))
    )
