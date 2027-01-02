+++
site = "lexisnexis.com"
name = "LexisNexis"
person_check = "always"
harm = "address"
way = "form"
optout = "https://consumer.risk.lexisnexis.com/optrequest"
domains = ["lexisnexis.com"]
needs = ["name", "address", "city", "state", "zip", "email", "phone", "birth date"]
goal = "The site confirms that it removed the data of the person"
days = 60
checked = 2026-12-28
+++

The old wizard is gone: one page has the whole form now.

1. Open the form. Give the name, the address, the email address, the phone number and the birth date.
2. The form also has a field for the Social Security number and one for the driver's license: stop, and ask the user.
3. Those two fields are optional. Leave them empty.
4. Choose the reason together with the user. The user does the check.
5. The site can keep the data for the police and for insurers.
