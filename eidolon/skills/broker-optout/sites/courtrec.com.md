+++
site = "courtrec.com"
name = "CourtRec"
covers = [
  "parkindatagroup.com",
  "propertyrec.com",
  "propertyrecord.com",
  "propertyrecs.com",
  "mypropertyrecs.com",
  "publicrecords.info",
  "publicrecords.us",
  "mypublicrecords.us",
]
person_check = "always"
harm = "address"
way = "form"
search = "https://dashboard.courtrec.com/opt-out/records?{near}&city={city}&state={state}"
optout = "https://dashboard.courtrec.com/opt-out"
domains = ["courtrec.com"]
needs = ["name", "city", "state"]
goal = "The page of the person is gone, and a new search does not find it"
confirmation = "The page says `Success: Information Removed`"
days = 2
checked = 2026-12-29
worked = 2026-12-29
references = ["https://easyoptouts.com/sites"]
+++

One request also removes the record from the sites in `covers`.
After some searches `mypublicrecords.us` answers `429`. Stop, and try again later.

1. Open the search link. It shows the records with their age and places. Without a city and a state it says `No results found`, and that proves nothing.
2. Let the user choose each record that is theirs.
3. Press `Remove My Info` next to the record. It sends nothing: it opens `Confirm Record to Remove`. If a box asks for `I AGREE`, the user decides about it.
4. The user does the check `I'm not a robot`.
5. After the OK of the user, press `Request Opt Out`.
6. Read the confirmation. No email follows.
7. Do it again for each record, and for each city where the user lived before.
