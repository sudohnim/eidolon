+++
site = "mylife.com"
name = "MyLife"
covers = ["reunion.com"]
harm = "address"
way = "form"
search = "https://www.google.com/search?q=site%3Amylife.com+OR+site%3Areunion.com+{quoted}"
optout = "https://www.mylife.com/privacyrequest"
domains = ["mylife.com", "reunion.com", "mylife.jotform.com"]
needs = ["name", "email", "city", "state", "zip", "birth date"]
person_check = "always"
goal = "The page of the person is gone, and a new search does not find it"
days = 30
checked = "2027-01-01"
references = ["https://github.com/leakydata/broker-remove"]
+++

`reunion.com` is the old name of this site. Its search shows an empty page for each name, so it proves nothing.

1. Open the form. It is in a frame, and the same form is at https://mylife.jotform.com/260284407610047.
2. Fill in the state, the name, the city, the ZIP code and the year of birth.
3. Put the email in "Email Validator" and press "Verify Email". This box belongs to `data-widgets.jotform.io`, so the email also goes there. If the site sends a code, the user gives it.
4. If the person has a page, put its link in the field for the profile.
5. The user does the human check and presses "Submit".
6. If the form fails, the user calls 1-888-704-1900 and asks for the removal.
7. The page often comes back. Look at it each month.
