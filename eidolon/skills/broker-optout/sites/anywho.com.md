+++
site = "anywho.com"
name = "AnyWho"
level = "unknown"
harm = "address"
way = "form"
search = "https://www.google.com/search?q=site%3Aanywho.com+{quoted}"
optout = "https://www.anywho.com/privacy"
domains = ["anywho.com"]
goal = "The page of the person is gone, and a new search does not find it"
days = 7
+++

The site has no form of its own that we found. On 2026-12-28 its privacy page led to spokeo.com.
Spokeo does not say that one request also counts for AnyWho.

1. Do the request on Spokeo first, with the playbook of spokeo.com.
2. After its waiting time, search on AnyWho again. Only this search proves that the page is gone.
3. If the page stays, tell the user. Do not send a second request.
