+++
site = "freepeoplesearch.com"
name = "FreePeopleSearch"
person_check = "sometimes"
harm = "address"
way = "form"
search = "https://www.google.com/search?q=site%3Afreepeoplesearch.com+{quoted}"
optout = "https://freepeoplesearch.com/opt-out"
domains = ["freepeoplesearch.com"]
needs = ["email", "name"]
goal = "The page of the person is gone, and a new search does not find it"
confirm_by = "email link"
days = 3
checked = 2026-12-28
references = ["https://github.com/leakydata/broker-remove"]
+++

1. Open the form. If the page checks the browser, wait. If the check needs a click, the user does it.
2. Give the email address, and accept the terms after the OK of the user.
3. The user opens the link in the email. It leads to the page with the records.
4. Nobody visited that page yet. Let the user choose each record that is theirs, and stop at a field that is not in `needs`.
