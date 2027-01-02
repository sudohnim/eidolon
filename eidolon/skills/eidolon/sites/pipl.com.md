+++
site = "pipl.com"
name = "Pipl"
person_check = "always"
harm = "address"
way = "form"
optout = "https://pipl.com/personal-information-removal-request"
domains = ["pipl.com"]
needs = ["name", "email", "phone"]
goal = "The site confirms that it removed the data of the person"
confirm_by = ""
days = 30
checked = 2026-12-28
+++

1. Open the form. It sends the data to `webto.salesforce.com`, the mail desk of the company. Show this to the user before the OK.
2. Give the name, the email address and the phone number. Choose `Deletion`, and write that the site must remove the data.
3. The user does the check.
4. The site answers by email in a few days. If it asks for a copy of an ID: stop, and ask the user.
