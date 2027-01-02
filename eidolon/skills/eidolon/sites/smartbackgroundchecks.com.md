+++
site = "smartbackgroundchecks.com"
name = "SmartBackgroundChecks"
person_check = "sometimes"
harm = "address"
way = "form"
search = "https://www.smartbackgroundchecks.com/people/{slug}/{city}/{state}"
optout = "https://privacy.smartbackgroundchecks.com/optout"
domains = ["smartbackgroundchecks.com"]
needs = ["name", "email", "state", "address", "city", "zip", "birth date"]
goal = "The page of the person is gone, and a new search does not find it"
confirmation = "The page says `Request Successfully Submitted`"
confirm_by = "page"
mail_from = ["smartbackgroundchecks.com"]
days = 3
checked = 2026-12-31
references = ["https://github.com/leakydata/broker-remove"]
steps_of = "peoplefinders.com"
+++

The form is the one of [PeopleFinders](peoplefinders.com.md). Do its steps on this site.
