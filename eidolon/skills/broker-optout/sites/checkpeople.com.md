+++
site = "checkpeople.com"
name = "CheckPeople"
level = "assist"
harm = "address"
way = "form"
search = "https://www.google.com/search?q=site%3Acheckpeople.com+{quoted}"
optout = "https://checkpeople.com/opt-out"
domains = ["checkpeople.com"]
needs = ["email", "name"]
goal = "The page of the person is gone, and a new search does not find it"
confirm_by = "email link"
days = 3
checked = 2026-12-28
references = ["https://github.com/leakydata/broker-remove"]
+++

On 2026-12-28 the search of the site went on to `information.com` and showed no list. It gives the name to that site.

1. Open the form. If the page checks the browser, wait. If the check needs a click, the user does it.
2. Give the email address, and accept the terms after the OK of the user.
3. The user opens the link in the email. It leads to the page with the records.
4. Nobody visited that page yet. Let the user choose each record that is theirs, and stop at a field that is not in `needs`.
