+++
site = "usphonebook.com"
name = "USPhoneBook"
level = "unknown"
harm = "address"
way = "form"
search = "https://www.google.com/search?q=site%3Ausphonebook.com+{quoted}"
optout = "https://privacy.usphonebook.com/optout"
domains = ["usphonebook.com"]
needs = ["name", "email", "state"]
goal = "The page of the person is gone, and a new search does not find it"
days = 3
references = ["https://github.com/leakydata/broker-remove"]
+++

The site belongs to the same group as FastPeopleSearch. Nobody visited it yet.

1. Search first. The search works for everyone, and it can show that no page is there.
2. Open the form. The page checks the browser first, and that can take 10 seconds. If the check needs a click, the user does it.
3. Choose that the person asks for themself. Give the name, the email address and the state, and press `Next`.
4. Stop at a field that is not in `needs`.
5. If the site refuses the state, record `refused` with its text. It takes no request by email.
