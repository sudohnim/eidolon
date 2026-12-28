+++
site = "peopleconnect.us"
name = "PeopleConnect"
covers = [
    "instantcheckmate.com",
    "intelius.com",
    "peoplefinder.com",
    "truthfinder.com",
    "ussearch.com",
]
level = "unknown"
harm = "address"
way = "form"
search = "https://www.google.com/search?q=site%3Ainstantcheckmate.com+OR+site%3Aintelius.com+OR+site%3Apeoplefinder.com+OR+site%3Atruthfinder.com+OR+site%3Aussearch.com+{quoted}"
optout = "https://suppression.peopleconnect.us/login"
domains = ["peopleconnect.us", "pstmrk.it"]
goal = "The control page shows the state Suppressed for each record of the person, after it loads again"
confirm_by = "email link"
days = 14
+++

1. Open the form, and give the email address that the record shows.
2. Open the link in the email.
3. Choose the record of the person, and set it to `Suppressed`.
4. One request hides the page on each site of this owner. It does not delete the data.
