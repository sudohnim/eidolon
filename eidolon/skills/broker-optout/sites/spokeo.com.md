+++
site = "spokeo.com"
name = "Spokeo"
level = "assist"
harm = "address"
way = "form"
search = "https://www.spokeo.com/{dashed}"
optout = "https://www.spokeo.com/optout"
domains = ["spokeo.com"]
needs = ["page link", "email"]
goal = "The page of the person is gone, and a new search does not find it"
confirmation = "After the link, the page says `We've received your request to remove this listing`"
confirm_by = "email link"
mail_from = ["spokeo.com"]
link_minutes = 4320
records = "one at a time"
days = 7
checked = 2026-12-31
references = ["https://blog.incogni.com/anywho-opt-out/", "https://www.technobezz.com/how-to-opt-out-spokeo-remove-personal-information"]
+++

The site refuses some browsers. Use a visible window.

1. Open the form, and paste the link of the page.
2. Give an email address, and send the form.
3. Open the link in the email. If the page does not load, ask the user if a VPN is on.
4. The site removes the page in 2 to 3 days.
