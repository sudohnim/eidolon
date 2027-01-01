+++
site = "floridaparcels.com"
name = "Florida Parcels"
states = ["fl"]
person_check = "always"
harm = "address"
way = "form"
search = "https://floridaparcels.com/search/voter/name/?n={last}+{first}"
optout = "https://floridaparcels.com/redaction/"
domains = ["floridaparcels.com"]
needs = ["page link", "email", "name"]
goal = "The page of the person is gone, and a new search does not find it"
days = 3
checked = 2027-01-01
+++

The site has voters and owners of property in Florida.
It takes no request from a program, so the user fills in the form.
Open its pages slowly: after a few fast ones, the site gives the error 429.

1. Find the page of the person with the search, and copy its link.
2. The user opens the form, and gives the link, the email address, the name and the reason.
3. The site answers within 72 hours. Each page needs its own request, and a request works about one year.
