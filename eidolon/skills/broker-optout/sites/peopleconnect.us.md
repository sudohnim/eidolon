+++
site = "peopleconnect.us"
name = "PeopleConnect"
covers = [
    "addresses.com",
    "instantcheckmate.com",
    "intelius.com",
    "peoplefinder.com",
    "truthfinder.com",
    "ussearch.com",
    "zabasearch.com",
]
human_check = "sometimes"
harm = "address"
way = "form"
search = "https://www.google.com/search?q=site%3Aaddresses.com+OR+site%3Ainstantcheckmate.com+OR+site%3Aintelius.com+OR+site%3Apeoplefinder.com+OR+site%3Atruthfinder.com+OR+site%3Aussearch.com+OR+site%3Azabasearch.com+{quoted}"
optout = "https://suppression.peopleconnect.us/login"
domains = ["peopleconnect.us", "pstmrk.it"]
mail_from = ["verifications.peopleconnect.us"]
needs = ["email", "birth date", "name", "other names"]
goal = "The control page shows the state Suppressed for each record of the person, after it loads again"
confirmation = "The page says that an email with a link follows"
confirm_by = "email link"
records = "one at a time"
link_minutes = 15
days = 14
checked = 2026-12-28
+++

Send the form and open the link in the same browser. A link from another browser does not work.

1. Open the form. Give the email address that the record of the person shows, because the site uses it as the proof. The user agrees to the terms.
2. Open the link in the email. It goes through `pstmrk.it`, a mail service. If a check comes, the user does it.
3. Give the birth date. It cannot change after it is saved, so say this in the batch. If another value is there already, stop and show it to the user.
4. Give the first, middle and last name, and the other names.
5. Let the user choose the record. If several records are theirs, repeat the steps for each one.
6. Set the state to `Suppressed`, and save it. The site shows no message.
7. Load https://suppression.peopleconnect.us/suppression-setting again, and read the state of each record.
8. One request hides the report on each site of this owner. It does not delete the data.
