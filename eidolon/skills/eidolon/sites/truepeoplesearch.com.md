+++
site = "truepeoplesearch.com"
name = "TruePeopleSearch"
person_check = "always"
harm = "address"
way = "form"
search = "https://www.truepeoplesearch.com/results?{near}"
optout = "https://www.truepeoplesearch.com/removal"
domains = ["truepeoplesearch.com"]
needs = ["name", "email", "state", "address", "city", "birth date"]
goal = "The page of the person is gone, and a new search does not find it"
confirmation = "A page says that the site got the request and works on it"
confirm_by = "email link"
mail_from = ["truepeoplesearch.com"]
link_minutes = 1440
days = 3
checked = 2026-12-31
references = ["https://github.com/leakydata/broker-remove"]
+++

The site can refuse a person in a state without a privacy law. Never choose a state where the user does not live.

1. Open the form. The user does the check.
2. Choose that the person asks for themself. If somebody acts for them, choose the agent, and also give the name and the email address of the agent. Give the name and the email address, and accept the terms after the OK of the user.
3. Open the link in the email. It works for 24 hours, and it leads to the real form.
4. Give the birth date, the street and the city. Compare them with the page of the person first. The phone number is optional: leave it empty.
5. The email `Privacy Request Processed` has the result. `We located your information` means that the request worked, and the page can stay for 3 days. `unable to locate any records` means that nothing is removed: correct the values, and send the form again.
6. If the site has several records of the person, send one request for each.
