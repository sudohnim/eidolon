+++
site = "beenverified.com"
name = "BeenVerified"
covers = [
    "bumper.com",
    "moneybot5000.com",
    "neighborwho.com",
    "numberguru.com",
    "ownerly.com",
    "peoplelooker.com",
    "peoplesmart.com",
    "reversephone.com",
]
human_check = "sometimes"
harm = "address"
way = "form"
search = "https://www.google.com/search?q=site%3Abeenverified.com+OR+site%3Abumper.com+OR+site%3Amoneybot5000.com+OR+site%3Aneighborwho.com+OR+site%3Anumberguru.com+OR+site%3Aownerly.com+OR+site%3Apeoplelooker.com+OR+site%3Apeoplesmart.com+OR+site%3Areversephone.com+{quoted}"
optout = "https://www.beenverified.com/svc/optout/search/optouts"
domains = [
    "beenverified.com",
    "bumper.com",
    "moneybot5000.com",
    "neighborwho.com",
    "numberguru.com",
    "ownerly.com",
    "peoplelooker.com",
    "peoplesmart.com",
    "reversephone.com",
]
needs = ["name", "email", "state"]
goal = "The page of the person is gone, and a new search does not find it"
confirmation = "The page says that an email follows, and a second email confirms the removal"
confirm_by = "email link"
link_minutes = 2880
records = "one at a time"
days = 2
checked = 2026-12-30
references = ["https://github.com/leakydata/broker-remove", "https://www.security.org/data-removal/opt-out/beenverified/"]
+++

One company has all these sites. It says that a request on one site also counts for the others: the new search proves it.

1. Open the form. It has a check below the fields. If it needs a click, the user does it.
2. Search with the first name, the last name and the state, and let the user choose the record.
3. Give the email address, and send the request. Open the link in the email.
4. The form removes only one record for each person. If there are more, the user writes to privacy@beenverified.com and names each one.
5. Property records have their own form on the same page. Do it too, if the user owns a house.
6. If a page stays on one of the other sites, do the same form there, such as https://www.peoplelooker.com/svc/optout/search/optouts or https://www.numberguru.com/svc/optout/search/optouts.
