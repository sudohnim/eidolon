+++
site = "propertyrecs.com"
name = "PropertyRecs"
covers = ["mypropertyrecs.com"]
level = "assist"
harm = "address"
way = "form"
search = "https://dashboard.mypropertyrecs.com/opt-out/records?{near}&city={city}&state={state}"
optout = "https://dashboard.mypropertyrecs.com/opt-out"
domains = ["propertyrecs.com", "mypropertyrecs.com"]
needs = ["name", "city", "state"]
goal = "The page of the person is gone, and a new search does not find it"
days = 2
checked = 2026-12-29
references = ["https://easyoptouts.com/sites"]
+++

The form is on `mypropertyrecs.com`, the account site of the same company.
Seven sites have this form: `courtrec.com`, `parkindatagroup.com`, `propertyrec.com`, `propertyrecord.com`, `propertyrecs.com`, `publicrecords.info` and `publicrecords.us`.
Nobody knows if one request counts for all of them, so do each one.

1. Open the search link. It shows the records with their age and places. Without a city and a state it says `No results found`, and that proves nothing.
2. Let the user choose each record that is theirs. Never press `Remove My Info` to look: the button can send the request at once.
3. After the OK of the user, press `Remove My Info` next to the record. If a box asks for `I AGREE`, the user decides about it.
4. Nobody visited the next page yet. Stop at a field that is not in `needs`.
5. Do it again for each record, and for each city where the user lived before.
