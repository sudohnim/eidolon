#!/usr/bin/env python3
"""Patch ghunt source to handle missing fields in Google API responses.

Applies two fixes for ghunt 2.3.3/2.3.4 regressions where Google changed
their API response structure:
  1. people.py  — missing 'container' key in cover photo metadata
  2. gmaps.py   — data list shorter than expected (index 24 out of range)
"""

import sys
from pathlib import Path

import ghunt

VENV = Path(ghunt.__file__).parent

PATCHES = [
    (
        VENV / "parsers/people.py",
        'cover_photo_data["metadata"]["container"]',
        'cover_photo_data.get("metadata", {}).get("container", "unknown")',
        "cover photo container key guard",
    ),
    (
        VENV / "helpers/gmaps.py",
        "if not data[24]:",
        "if not (len(data) > 24 and data[24]):",
        "gmaps data[24] bounds check",
    ),
]


def main():
    for path, old, new, description in PATCHES:
        src = path.read_text()
        if old in src:
            path.write_text(src.replace(old, new))
        elif new not in src:
            sys.exit(f"patch-ghunt: FAILED, ghunt changed: {description}")
        print(f"patch-ghunt: OK, {description}")


if __name__ == "__main__":
    main()
