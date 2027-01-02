+++
site = "npiprofile.com"
name = "NPI Profile"
harm = "address"
way = "form"
search = "https://npiprofile.com/npi-lookup/?s={first}%20{last}&State={state}"
optout = "https://npiprofile.com/opt-out"
domains = ["npiprofile.com"]
needs = ["page link"]
goal = "The page of the person is gone, and a new search does not find it"
days = 7
checked = 2027-01-01
+++

The site has only people who work in health care.

1. Find the page of the person with the search. Its link ends with a number of ten digits.
2. Open the form, type this number, and choose `Continue`.
3. Look at the name on the record, and choose `Remove from NPI Profile`.
