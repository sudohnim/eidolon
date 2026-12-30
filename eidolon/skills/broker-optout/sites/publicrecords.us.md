+++
site = "publicrecords.us"
name = "PublicRecords.us"
level = "assist"
harm = "address"
way = "form"
search = "https://dashboard.mypublicrecords.us/opt-out/records?{near}&city={city}&state={state}"
optout = "https://dashboard.mypublicrecords.us/opt-out"
domains = ["publicrecords.us", "mypublicrecords.us"]
needs = ["name", "city", "state"]
goal = "The page of the person is gone, and a new search does not find it"
days = 2
checked = 2026-12-29
references = ["https://easyoptouts.com/sites"]
+++

The form is on `mypublicrecords.us`, the account site of the same company.
`courtrec.com` has the same form, so do that request first. Then search here: the record can be gone.
After some searches the site answers `429`. Stop, and try again later.
Nobody sent this form yet. Steps 3 to 5 are from `courtrec.com`.

1. Open the search link. It shows the records with their age and places. Without a city and a state it says `No results found`, and that proves nothing.
2. Let the user choose each record that is theirs.
3. Press `Remove My Info` next to the record. It sends nothing: it opens `Confirm Record to Remove`. If a box asks for `I AGREE`, the user decides about it.
4. The user does the check `I'm not a robot`.
5. After the OK of the user, press `Request Opt Out`.
6. Read what the page says. Stop at a field that is not in `needs`.
7. Do it again for each record, and for each city where the user lived before.
