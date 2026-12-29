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
level = "assist"
harm = "address"
way = "form"
search = "https://www.google.com/search?q=site%3Aprivatereports.com+OR+site%3Abackgroundcheckers.net+OR+site%3Achecksecrets.com+OR+site%3Ainmatessearcher.com+OR+site%3Amugshotlook.com+OR+site%3Apeoplesearch123.com+OR+site%3Apeoplesearcher.com+OR+site%3Apeoplesearchusa.org+OR+site%3Apersonsearchers.com+OR+site%3Aprivaterecords.net+OR+site%3Apublicsearcher.com+OR+site%3Asealedrecords.net+OR+site%3Asecretinfo.org+OR+site%3Atruthrecord.org+OR+site%3Aweinform.org+{quoted}"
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
records = "one at a time"
days = 7
checked = 2026-12-28
references = ["https://github.com/leakydata/broker-remove"]
+++

All these sites have the same form, and one request counts for all of them.

On 2026-12-28 the search of the site showed no list before the visitor accepts its terms. The user decides about them.

1. Open the form, and choose `Remove My Information`. The other choice, `Your Privacy Choices`, does not remove a page.
2. Give the name, the birth date, the city, the ZIP code, the state and the email address.
3. The user opens the link in the email. Nobody wrote down its sender yet, so the level is `assist`.
4. Do it again for each city where the user lived before.
