+++
site = "peopleconnect.us"
name = "PeopleConnect"
covers = [
    "addresses.com",
    "arrestrecordsearch.com",
    "backgroundchecks.us",
    "brbpub.com",
    "callercomplaints.com",
    "cellphonedirectory.com",
    "cheaterslie.com",
    "courthousedirectory.us",
    "courtlocations.com",
    "courtreference.com",
    "criminalrecords.com",
    "easybackgroundchecks.com",
    "freebackgroundchecksusa.com",
    "freepeople-search.com",
    "getfullreport.com",
    "instantcheckmate.com",
    "intelius.com",
    "locaterecord.net",
    "onlinesearches.com",
    "peoplefind.com",
    "peoplefinder.com",
    "peoplelookup.com",
    "publicrecords.com",
    "publicrecords360.com",
    "recordlocator.net",
    "reversephonelookup.com",
    "snoopstation.com",
    "telephonenumberlookups.com",
    "truthfinder.com",
    "unitedstatesbackgroundchecks.com",
    "ussearch.com",
    "zabasearch.com",
]
person_check = "sometimes"
harm = "address"
way = "form"
search = "https://www.intelius.com/results/?firstName={first}&lastName={last}&state={state}&city={city}"
optout = "https://suppression.peopleconnect.us/login"
domains = ["peopleconnect.us", "pstmrk.it", "intelius.com"]
mail_from = ["verifications.peopleconnect.us"]
needs = ["email", "birth date", "name", "other names"]
goal = "The control page shows the state Suppressed for each record of the person, after it loads again"
confirmation = "The page says that an email with a link follows"
confirm_by = "email link"
link_minutes = 15
days = 14
checked = 2026-12-28
+++

One search on `intelius.com` shows the records of the whole group. If a window asks for more details, press `SKIP`.

Send the form and open the link in the same browser. A link from another browser does not work.

1. Open the form. Give the email address that the record of the person shows, because the site uses it as the proof. The user agrees to the terms.
2. Open the link in the email. It goes through `pstmrk.it`, a mail service. If a check comes, the user does it.
3. Give the birth date. It cannot change after it is saved, so say this in the batch. If another value is there already, stop and show it to the user.
4. Give the first, middle and last name, and the other names.
5. Let the user choose the record. If several records are theirs, repeat the steps for each one.
6. Set the state to `Suppressed`, and save it. The site shows no message.
7. Load https://suppression.peopleconnect.us/suppression-setting again, and read the state of each record.
8. One request hides the report on each site of this owner. It does not delete the data.
