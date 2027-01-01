"""An invented people-search site on localhost, to try a playbook and its repair.

uv run python tests/broker_site.py 8765
"""

import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

FIELDS = {"record": "Link of your page", "email": "Email address"}
#: what changed on the site: the first part of the path
CASES = {
    "same": {},
    "layout": {"layout": True},
    "harmless": {"more": {"state": "State"}},
    "sensitive": {"more": {"license": "Number of your driver's license"}},
    "domain": {"target": "https://opt-out.example.net/remove"},
    "moved": {"gone": True, "privacy": '<a href="/moved/leave">Remove my data</a>'},
    "closed": {"gone": True, "privacy": "We sell data about people."},
    "error": {"status": 500},
    "captcha": {"captcha": True},
    "picture": {"more": {"answer": "Type the letters that you see in the picture"}},
    "silent": {"confirmation": "Welcome"},
    "unknown": {"confirmation": "We know nobody with this email and this link."},
    # the results show the same line for two people
    "twin": {
        "line": "Jane Quackenbush, 41, Albany, NY",
        "records": {
            "2": "Jane K Quackenbush, 41, born October 1985",
            "1": "Jane R Quackenbush, 41, born March 1985",
        },
    },
}
CONFIRMATION = "Check your email. The link works for 15 minutes."
RECORDS = {"1": "Jane Quackenbush, 41, Albany, NY", "2": "Jane Quackenbush, 77"}


def form(case):
    fields = FIELDS | case.get("more", {})
    row = '<p><label>{1}<br><input name="{0}"></label></p>'
    if case.get("layout"):
        row = '<li>{1}: <input name="{0}" aria-label="{1}"></li>'
    rows = "".join(row.format(*x) for x in fields.items())
    if case.get("captcha"):
        rows += "<p><label><input type=checkbox> I am not a robot</label></p>"
    target = f' action="{case["target"]}"' if "target" in case else ""
    form = f"<form method=post{target}>{rows}<button>Send</button></form>"
    return f"<h1>Remove your page</h1>{form}"


class Site(BaseHTTPRequestHandler):
    #: the forms that arrived, and the records that are gone
    sent: list[dict[str, str]] = []
    gone: set[str] = set()

    def do_GET(self):
        name, _, page = urlsplit(self.path).path.strip("/").partition("/")
        case = CASES.get(name)
        if case is None:
            rows = "".join(f'<li><a href="/{c}/optout">{c}</a></li>' for c in CASES)
            return self.show(f"<ul>{rows}</ul>", 404 if name else 200)
        if "status" in case:
            return self.show("<h1>Error</h1>", case["status"])
        records = case.get("records", RECORDS)
        if page == "search":
            left = {k: v for k, v in records.items() if k not in self.gone}
            links = "".join(
                f'<li><a href="/{name}/p/{k}">{case.get("line", v)}</a></li>'
                for k, v in left.items()
            )
            return self.show(f"<h1>Results</h1><ul>{links or 'No results'}</ul>")
        if page[:2] == "p/" and page[2:] in records.keys() - self.gone:
            return self.show(f"<h1>{records[page[2:]]}</h1><p>Lives in Albany, NY</p>")
        if page == "privacy":
            return self.show(f"<h1>Privacy</h1><p>{case.get('privacy', '')}</p>")
        if page == ("leave" if name == "moved" else "optout") and name != "closed":
            return self.show(form(case))
        self.show("<h1>Not found</h1>", 404)

    def do_POST(self):
        name = self.path.strip("/").partition("/")[0]
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        fields = {k: v[0] for k, v in parse_qs(body).items()}
        self.sent.append(fields)
        self.gone.add(fields.get("record", "").rpartition("/")[2])
        self.show(f"<p>{CASES[name].get('confirmation', CONFIRMATION)}</p>")

    def show(self, body, status=200):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(f"<!doctype html><title>Peek</title>{body}".encode())

    def log_message(self, *_):
        """No line for each request."""


def serve(port=0):
    return ThreadingHTTPServer(("127.0.0.1", port), Site)


if __name__ == "__main__":
    serve(int(sys.argv[1]) if len(sys.argv) > 1 else 8765).serve_forever()
