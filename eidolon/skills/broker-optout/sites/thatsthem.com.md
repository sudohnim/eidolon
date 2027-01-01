+++
site = "thatsthem.com"
name = "ThatsThem"
human_check = "always"
harm = "address"
way = "form"
search = "https://thatsthem.com/name/{dashed}/{city}-{state}"
optout = "https://thatsthem.com/optout"
domains = ["thatsthem.com"]
needs = ["name", "address", "city", "state", "zip", "email", "phone"]
goal = "The page of the person is gone, and a new search does not find it"
confirmation = "The page says `Request Submitted!`"
confirm_by = "page"
records = "one at a time"
days = 4
checked = 2026-12-28
references = ["https://github.com/leakydata/broker-remove"]
+++

1. Find the page of the person with the search.
2. Open the form. Give the name, the address, the email address and the phone number, as the page shows them. All fields are necessary.
3. The user does the check. Send the form, and wait on the page until it says that the request is there. An email comes only when the removal is complete.
4. Do it again for each other email address on the page.
5. Spokeo owns this site, but do both requests.
