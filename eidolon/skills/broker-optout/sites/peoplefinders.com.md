+++
site = "peoplefinders.com"
name = "PeopleFinders"
covers = ["privateeye.com"]
level = "assist"
harm = "address"
way = "form"
search = "https://www.google.com/search?q=site%3Apeoplefinders.com+OR+site%3Aprivateeye.com+{quoted}"
optout = "https://privacy.peoplefinders.com/optout"
domains = ["peoplefinders.com", "privateeye.com"]
needs = ["name", "email", "state"]
goal = "The page of the person is gone, and a new search does not find it"
days = 3
checked = 2026-12-28
references = ["https://github.com/leakydata/broker-remove"]
+++

The form is only for people in a state with a privacy law, and it refuses the others. Never choose a state where the user does not live.

1. Search first. The search works for everyone, and it can show that no page is there.
2. Open the form. The page checks the browser first, and that can take 10 seconds. If the check needs a click, the user does it.
3. Choose that the person asks for themself. Give the name, the email address and the state, and press `Next`.
4. Nobody visited the next page yet. Stop at a field that is not in `needs`.
5. If the site refuses the state, record `refused` with its text. It takes no request by email.
6. `privateeye.com` has no records: its search shows the ones of PeopleFinders.
