+++
site = "voterrecords.com"
name = "VoterRecords"
states = ["ak", "ar", "co", "ct", "dc", "fl", "id", "la", "mi", "ms", "nc", "nj", "nv", "oh", "ok", "ri", "wa"]
harm = "address"
way = "form"
search = "https://voterrecords.com/voters/{slug}/1"
optout = "https://voterrecords.com/manage-privacy-choices"
domains = ["voterrecords.com"]
goal = "The page of the person is gone, and a new search does not find it"
days = 7
+++

The site has only voters of the states in `states`.
On 2027-01-01 the list and the form showed a check for a person, so nobody saw the fields.

1. The user opens the search link, does the check, and looks for the person.
2. The user opens the form, and does the check.
3. Show each field to the user before you fill it in.
