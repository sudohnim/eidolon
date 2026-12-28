+++
site = "veripages.com"
name = "VeriPages"
level = "assist"
harm = "address"
way = "form"
search = "https://www.google.com/search?q=site%3Averipages.com+{quoted}"
optout = "https://veripages.com/inner/control-privacy"
domains = ["veripages.com"]
needs = ["page link", "email"]
goal = "The page of the person is gone, and a new search does not find it"
confirm_by = "email link"
days = 7
checked = 2026-12-28
references = ["https://github.com/leakydata/broker-remove"]
+++

1. Find the page of the person with the search, and copy its link.
2. Open the form page, and press `Start Removal Process`. The site can refuse the browser there: then the user tries another one, or writes to support@veripages.com with the link of the page.
3. Paste the link, and give the email address.
4. The site says that it checks who the person is. If it asks for a copy of an ID: stop, and ask the user.
