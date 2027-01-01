+++
site = "peoplebyname.com"
name = "PeopleByName"
person_check = "always"
harm = "address"
way = "form"
search = "https://www.google.com/search?q=site%3Apeoplebyname.com+{quoted}"
optout = "https://www.peoplebyname.com/remove.php"
domains = ["peoplebyname.com"]
needs = ["name", "email"]
goal = "The page of the person is gone, and a new search does not find it"
days = 7
checked = 2026-12-30
references = ["https://github.com/leakydata/broker-remove"]
+++

The site belongs to the same group as InfoTracer.

The site calls its list of people a former directory, and its search takes only phone numbers.

1. Open the form. The user does the check that comes first.
2. Give the first name, the last name and the email address. The form also takes the numbers of up to five records.
3. The number is at the top right of each record. If no record of the user is found, do not send the form.
4. Leave the reason empty, or write that the user wants to be removed. The user does the check at the end.
5. The site sends an email when the record is gone.
6. If the page does not work, open https://www.peoplebyname.com/contact.php, and choose the subject for a removal.
