+++
site = "acxiom.com"
name = "Acxiom"
level = "assist"
harm = "marketing"
way = "form"
optout = "https://www.acxiom.com/optout/"
domains = ["acxiom.com", "optoutprescreen.com"]
needs = ["name", "address", "city", "state", "zip", "email", "phone"]
goal = "The site confirms that it does not sell the data of the person for advertising"
confirm_by = "email link"
days = 30
checked = 2026-12-28
+++

1. Open the page, and choose the opt-out for a person in the US. Nobody saw the fields of the form yet: stop at a field that is not in `needs`.
2. Give a real email address. Without the answer to the email, the site does nothing.
3. This request stops only the sale for advertising. The same page also has a form to delete the data, at `enterpriseot-privacy.my.onetrust.com`. The user decides before the data goes there.
4. For credit offers by mail, the user also opens https://www.optoutprescreen.com.
