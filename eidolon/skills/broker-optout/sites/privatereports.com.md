+++
site = "privatereports.com"
name = "PrivateReports"
covers = [
    "backgroundcheckers.net",
    "checksecrets.com",
    "inmatessearcher.com",
    "mugshotlook.com",
    "peoplesearch123.com",
    "peoplesearcher.com",
    "peoplesearchusa.org",
    "personsearchers.com",
    "privaterecords.net",
    "publicsearcher.com",
    "sealedrecords.net",
    "secretinfo.org",
    "truthrecord.org",
    "weinform.org",
]
harm = "address"
way = "form"
optout = "https://www.privatereports.com/api/helper/optOutLight/search"
domains = [
    "privatereports.com",
    "backgroundcheckers.net",
    "checksecrets.com",
    "inmatessearcher.com",
    "mugshotlook.com",
    "peoplesearch123.com",
    "peoplesearcher.com",
    "peoplesearchusa.org",
    "personsearchers.com",
    "privaterecords.net",
    "publicsearcher.com",
    "sealedrecords.net",
    "secretinfo.org",
    "truthrecord.org",
    "weinform.org",
]
needs = ["name", "birth date", "city", "state", "zip", "email"]
goal = "The page of the person is gone, and a new search does not find it"
confirmation = "After the link in the email, the page says that the removal is confirmed"
confirm_by = "email link"
days = 7
checked = 2026-12-28
references = ["https://github.com/leakydata/broker-remove"]
+++

All these sites have the same form, and one request counts for all of them.

Nobody can look there first: on 2026-12-28 the search showed no list before the visitor accepts its terms. On 2027-01-01 `peoplesearcher.com` also wanted a credit card: stop, and ask the user.

1. Open the form, and choose `Remove My Information`. The other choice, `Your Privacy Choices`, does not remove a page.
2. Give the name, the birth date, the city, the ZIP code, the state and the email address.
3. The user opens the link in the email. Nobody wrote down its sender yet.
4. Do it again for each city where the user lived before.
