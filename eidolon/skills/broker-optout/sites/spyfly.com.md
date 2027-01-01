+++
site = "spyfly.com"
name = "SpyFly"
person_check = "always"
harm = "address"
way = "form"
search = "https://www.spyfly.com/"
optout = "https://www.spyfly.com/help-center/privacy-requests"
domains = ["spyfly.com"]
needs = ["name", "city", "state", "zip", "age", "email"]
goal = "The page of the person is gone, and a new search does not find it"
confirm_by = "email code"
days = 2
checked = 2026-12-28
references = ["https://github.com/leakydata/broker-remove"]
+++

Other sites have the same form, but each one needs its own request.
The search of the site shows a check for a person before its list. The user does it.

1. Open the form. If the site shows a line to wait in, wait. The page loads again by itself.
2. Choose `Suppress My Public Records Profile`.
3. Give the name, the city, the state, the ZIP code and the age. Leave a field alone that the page does not show.
4. The user does the check.
5. Give the email address. The site sends a code, and the user types it.
6. Let the user choose each record that is theirs.
7. An email confirms the request. A record that comes later needs a new request.
