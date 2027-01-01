+++
site = "radaris.com"
name = "Radaris"
person_check = "always"
harm = "address"
way = "form"
search = "https://radaris.com/p/{first}/{last}/"
optout = "https://radaris.com/control-privacy"
domains = ["radaris.com"]
needs = ["page link", "name", "email"]
goal = "The page of the person is gone, and a new search does not find it"
confirm_by = "email link"
days = 3
checked = 2026-12-30
references = ["https://github.com/leakydata/broker-remove"]
+++

The search shows people from all states. Look for the city and the age.

1. Find the page of the person with the search. Look also at the pages `radaris.com/~First-Last`.
2. Open the form, choose the page, and press `Next`. If the site asks for the link, paste it.
3. Give the email address. The user does the check.
4. Open the link in the email. If the site asks for an account, the user decides.
