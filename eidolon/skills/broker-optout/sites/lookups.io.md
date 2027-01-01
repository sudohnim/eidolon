+++
site = "lookups.io"
name = "Lookups.io"
person_check = "always"
harm = "address"
way = "form"
search = "https://lookups.io/name/{dashed}/{city}-{state}"
optout = "https://lookups.io/opt-out"
domains = ["lookups.io"]
needs = ["page link", "email"]
goal = "The page of the person is gone, and a new search does not find it"
confirm_by = "email code"
days = 1
checked = 2027-01-01
+++

On 2027-01-01 the search did not end in our browser.

1. Find the page of the person with the search, and copy its link. It starts with `https://lookups.io/p/`.
2. Open the form, paste the link, and choose `Continue`.
3. Give the email address. The site refuses an address of a temporary mailbox.
4. The user does the check.
5. The site sends a code of six digits, and the user types it. The code works 10 minutes.
6. Choose `Verify and remove`. Each page needs its own request.
