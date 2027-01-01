+++
site = "spydialer.com"
name = "SpyDialer"
person_check = "sometimes"
harm = "address"
way = "form"
search = "https://www.google.com/search?q=site%3Aspydialer.com+{quoted}"
optout = "https://privacy.spydialer.com/optout"
domains = ["spydialer.com"]
needs = ["name", "email", "state", "address", "city", "zip", "birth date"]
goal = "The page of the person is gone, and a new search does not find it"
confirmation = "The page says `Request Successfully Submitted`"
confirm_by = "page"
days = 3
checked = 2026-12-28
references = ["https://github.com/leakydata/broker-remove"]
steps_of = "peoplefinders.com"
+++

The form is the one of [PeopleFinders](peoplefinders.com.md). Do its steps on this site.
Nobody saw the page after `Next` here: PeopleFinders showed it on 2026-12-30.
