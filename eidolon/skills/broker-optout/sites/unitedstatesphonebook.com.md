+++
site = "unitedstatesphonebook.com"
name = "United States Phone Book"
level = "assist"
harm = "address"
way = "form"
search = "https://www.unitedstatesphonebook.com/"
optout = "https://www.unitedstatesphonebook.com/contact.php"
domains = ["unitedstatesphonebook.com"]
needs = ["name", "state"]
goal = "The page of the person is gone, and a new search does not find it"
records = "one at a time"
days = 2
checked = 2026-12-28
references = ["https://github.com/leakydata/broker-remove"]
+++

The site shows old entries of the phone book. It has none from California, and it takes no request by email.

1. Search with the first name, the last name and each state where the user lived. Search again with only the last name, because an entry can have one letter for the first name.
2. Compare the address and the phone number. An entry with the same letter can be another person.
3. Press the button to remove the entry, next to it. Nobody saw the page after it yet: stop if it asks for more.
