+++
site = "peoplefinders.com"
name = "PeopleFinders"
covers = ["privateeye.com"] # its search shows the records of PeopleFinders
person_check = "sometimes"
harm = "address"
way = "form"
search = "https://www.peoplefinders.com/people/{slug}/{state}/{city}"
optout = "https://privacy.peoplefinders.com/optout"
domains = ["peoplefinders.com", "privateeye.com"]
needs = ["name", "email", "state", "address", "city", "zip", "birth date"]
goal = "The page of the person is gone, and a new search does not find it"
confirmation = "The page says `Request Successfully Submitted`"
confirm_by = "page"
mail_from = ["peoplefinders.com"]
days = 3
checked = 2026-12-31
references = ["https://github.com/leakydata/broker-remove"]
+++

The form is only for people in a state with a privacy law, and it refuses the others. Never choose a state where the user does not live.

1. Search first. The search works for everyone, and it can show that no page is there.
2. Open the form. The page checks the browser first, and that can take 10 seconds. If the check needs a click, the user does it.
3. Choose that the person asks for themself. If somebody acts for them, choose the agent, and also give the name and the email address of the agent. Give the name, the email address and the state, and press `Next`.
4. The next page wants the street, the city and the ZIP code, or the birth date. Give what the user approved in the batch, and compare it with the page of the person first: with a wrong house number, the site finds nothing. The phone number is optional: leave it empty.
5. Compare the name with the page of the person: nobody can change the request later. The user ticks the certification. Then press `Submit Request`.
6. The page proves only that the request arrived. The email `Privacy Request Processed` has the result, and it goes to the person and to the agent. `unable to locate any records` means that nothing is removed: correct the values, and send the form again.
7. If the site refuses the state, record `refused` with its text. It takes no request by email.
