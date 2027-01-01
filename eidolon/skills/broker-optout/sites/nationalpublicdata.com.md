+++
site = "nationalpublicdata.com"
name = "National Public Data"
human_check = "sometimes"
harm = "address"
way = "form"
search = "https://www.google.com/search?q=site%3Anationalpublicdata.com+{quoted}"
optout = "https://nationalpublicdata.com/optout.html"
domains = ["nationalpublicdata.com"]
needs = ["page link", "email"]
goal = "The page of the person is gone, and a new search does not find it"
confirm_by = "email link"
records = "one at a time"
days = 7
checked = 2026-12-28
references = ["https://github.com/leakydata/broker-remove"]
+++

1. Find the page of the person with the search, and copy its link.
2. Open the form, and paste the link. If a check comes, the user does it.
3. Give the email address if the site asks for it, and open the link in the email.
4. One link can leave other records of the person. Search again, and repeat the steps.
