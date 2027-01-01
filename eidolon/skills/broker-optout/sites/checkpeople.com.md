+++
site = "checkpeople.com"
name = "CheckPeople"
person_check = "sometimes"
harm = "address"
way = "form"
search = "https://checkpeople.com/name/{dashed}"
optout = "https://checkpeople.com/opt-out"
domains = ["checkpeople.com", "awstrack.me"]
mail_from = ["checkpeople.com"]
needs = ["email", "name", "birth date"]
goal = "The page of the person is gone, and a new search does not find it"
confirm_by = "email link"
link_minutes = 1440
days = 3
checked = 2026-12-31
references = ["https://github.com/leakydata/broker-remove"]
+++

The search shows people from all states. Look for the city and the age.

1. Open the form. If the page checks the browser, wait. If the check needs a click, the user does it.
2. Give the email address, and accept the terms after the OK of the user.
3. Open the link in the email. It works for 24 hours, and it goes through `awstrack.me`, a mail service. If the site refuses the network, ask the user if a VPN is on.
4. Give the birth date, and tick the box under it. It cannot change after it is saved, so say this in the batch.
5. Give the first, middle and last name.
6. Let the user choose each record that is theirs. Nobody saw this list yet, so stop at a field that is not in `needs`.
7. If the page says `unable to find any results`, it has no record for this name and birth date, and no request is sent. Search the site again: if the page of the person is still there, show it to the user.
