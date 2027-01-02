+++
site = "coloradoresidentdirectory.com"
name = "Colorado Resident Directory"
states = ["co"]
person_check = "always"
harm = "address"
way = "form"
search = "https://www.coloradoresidentdirectory.com/name/{slug}/{city}"
optout = "https://www.coloradoresidentdirectory.com/opt-out"
domains = ["coloradoresidentdirectory.com"]
needs = ["page link"]
goal = "The page of the person is gone, and a new search does not find it"
days = 7
checked = 2027-01-01
+++

The site has only voters of Colorado.

1. Find the page of the person with the search, and copy its link.
2. Open the form, and paste the link.
3. The user answers the small question about two letters, because it is a check for a person.
4. This is step 1 of the site, and nobody visited the next step yet. Stop at a field that is not in `needs`.
