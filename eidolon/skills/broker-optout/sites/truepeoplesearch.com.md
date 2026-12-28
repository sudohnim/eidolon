+++
site = "truepeoplesearch.com"
name = "TruePeopleSearch"
level = "assist"
harm = "address"
way = "form"
search = "https://www.truepeoplesearch.com/results?{near}"
optout = "https://www.truepeoplesearch.com/removal"
domains = ["truepeoplesearch.com"]
needs = ["name", "email"]
goal = "The page of the person is gone, and a new search does not find it"
confirmation = "A page says that the site got the request and works on it"
confirm_by = "email link"
link_minutes = 1440
days = 3
checked = 2026-12-28
references = ["https://github.com/leakydata/broker-remove"]
+++

The site can refuse a person in a state without a privacy law. Never choose a state where the user does not live.

1. Open the form. The user does the check.
2. Choose that the person asks for themself. Give the name and the email address, and accept the terms after the OK of the user.
3. Open the link in the email. It works for 24 hours, and it leads to the real form.
4. Nobody visited that form yet. Fill in what the page of the person shows, and stop at a field that is not in `needs`.
5. The site shows a page that confirms the request, and sends an email.
