"""Make eidolon/data/companies.json from the public register of California.

python bin/companies.py
"""

import csv
import io
import json
import re
from datetime import date
from urllib.parse import urlsplit

import httpx

from eidolon.core.playbooks import playbook_of
from eidolon.utils import PACKAGE_DIR

REGISTER = "https://cppa.ca.gov/data_broker_registry/registry.csv"
FILE = PACKAGE_DIR / "data/companies.json"
_EMAIL = re.compile(r"[\w.+-]+@([a-z0-9-]+\.)+[a-z]{2,}")


def _host(website: str) -> str:
    link = website.strip().lower()
    host = urlsplit(link if "//" in link else f"//{link}").hostname or ""
    return host.removeprefix("www.")


def companies(text: str) -> list[dict[str, str]]:
    """The companies with an email address and without a playbook, by domain."""
    out = {}
    for row in csv.DictReader(io.StringIO(text)):
        name = row["Data broker name:"].strip()
        host = _host(row["Data broker primary website:"])
        email = row["Data broker primary contact email address:"].strip().lower()
        if "." in host and _EMAIL.fullmatch(email) and not playbook_of(host):
            out.setdefault(host, {"name": name, "domain": host, "email": email})
    return [out[host] for host in sorted(out)]


def main() -> None:
    answer = httpx.get(REGISTER, follow_redirects=True, timeout=60).raise_for_status()
    found = companies(answer.content.decode("utf-8-sig"))
    table = {"source": REGISTER, "day": str(date.today()), "companies": found}
    FILE.write_text(json.dumps(table, indent=1, ensure_ascii=False) + "\n")
    print(f"{len(found)} companies")


if __name__ == "__main__":
    main()
