# Leave a people-search site by hand

Each file in this folder is a playbook: how one person leaves one site.
You need only a browser.

## Leave a site

1. Open the file of the site, such as `spokeo.com.md`. Look in `covers` too: one request can leave several sites.
2. Look at `broken`. If it has a reason, no request works on this site now. If `checked` is not there, nobody tried the steps yet, so go slowly.
3. If the file has `states`, and you never lived in one of them, leave this site out. Open the link in `search`. Without one, the site shows no page to a visitor: continue with step 5. Put your own data in place of the words in braces, and remove the braces:

   | Word | Put this | Example |
   |---|---|---|
   | `{dashed}` | Your name with a dash | `Jane-Doe` |
   | `{slug}` | The same in small letters | `jane-doe` |
   | `{first}`, `{last}` | Your first name, and your last name | `Jane`, `Doe` |
   | `{initial}` | The first letter of your last name, small | `d` |
   | `{city}` | Your city in small letters, with a dash. Without a city, remove the rest of the link. | `new-york` |
   | `{state}` | The two letters of your state. Without a state, remove the rest of the link. | `ny` |
   | `{state_name}` | The full name of your state in small letters, with a dash. Without a state, remove the rest of the link. | `new-york` |
   | `{path}` | Your name, state and city in small letters, with `+` between two words | `jane+doe/new+york/albany` |
   | `{split}` | Your first name, last name and city, for a search in a link | `first=Jane&last=Doe&citystatezip=Albany,+NY` |
   | `{quoted}` | Your name in quotation marks, then your city | `"Jane Doe" Albany` |
   | `{near}` | Your name and your city, for a search in a link | `name=Jane+Doe&citystatezip=Albany,+NY` |

4. Look for your page, and compare the age, the places and the relatives. Another person can have your name.
5. Open the link in `optout`, and do the steps at the end of the file. With `steps_of`, the other steps are in the file of that site.
6. Give only what is in `needs`. Never give an ID number, a payment or a password of another account.
7. Continue only on the sites in `domains`. If a step opens another site, stop.
8. If `confirm_by` is `email link`, open the link in the email soon. `link_minutes` says how long it works.
9. Wait the number of `days`. Then search again: your request worked only if the `goal` is true.

These sites buy new data, so search again every 4 months.

## Repair a playbook

A form can change.
Correct the file, and send the change to the project.

1. Change `optout`, `needs` and the steps to what the site shows now.
2. If the form shows a check for a person, such as a CAPTCHA, correct `person_check`. For a phone check, set `confirm_by` to `phone call`. For a login, add `account` to `needs`. Add no step that goes around it.
3. If no way leads to the `goal`, write the reason in `broken`. Never change the `goal`.
4. Set `checked` to the day of your visit. Set `worked` only after a new search did not find your page.
5. Write no data of a person in the file.
6. Ask for no ID, payment or password. If the site can ask for one, end the sentence with `: stop, and ask the user.` Eidolon does not load a file that asks for it.

Two people must review a new playbook, and each change of `optout`, `search`, `write_to`, `domains`, `covers`, `mail_from`, `needs`, `steps_of` or a link in the steps.
A false entry there sends the data of many people to a stranger.
The check of the project marks such a change.

## The fields

| Field | Meaning |
|---|---|
| `site`, `name` | The domain and the name of the site |
| `covers` | Other sites that the same request leaves |
| `states` | The two letters of each state, if the site has only people of these states |
| `broken` | Why no request works on this site now |
| `harm` | The worst thing that the site shows |
| `way` | A form, an email or a phone call |
| `write_to` | Who gets the request, if the way is an email |
| `search`, `optout` | The search and the form |
| `search_needs` | What the search asks for, if a name and a place are not enough |
| `domains` | The only sites that a step can open |
| `mail_from` | Who sends the confirmation |
| `needs` | What the form asks for |
| `person_check` | If the form shows a check for a person, such as a CAPTCHA: `never`, `sometimes` or `always`. Without this field, nobody knows it. |
| `goal` | What proves that the request worked |
| `confirmation`, `confirm_by` | What the site shows after the form, and how you confirm |
| `link_minutes`, `days` | How long the link works, and how long the site needs |
| `checked`, `worked` | The last visit, and the last request that a new search proved |
| `references` | Where a fact came from |
| `steps_of` | Another site with the same form. This file has only what is different. |

## An example

The site does not exist.
The facts are between the two lines of `+++`, and the steps come after them.

```
+++
site = "example.com"
name = "Example People Search"
covers = ["clone-of-example.com"]
harm = "address"
way = "form"
search = "https://example.com/{dashed}"
optout = "https://example.com/optout"
domains = ["example.com"]
mail_from = ["mail.example.com"]
needs = ["page link", "email"]
person_check = "never"
goal = "The page of the person is gone, and a new search does not find it"
confirmation = "The page says: check your email"
confirm_by = "email link"
link_minutes = 15
days = 7
checked = 2026-12-27
worked = ""
references = ["https://github.com/example/playbooks"]
+++

The site can ask for an ID: stop, and ask the user.

1. Open the search link, and find the page of the person.
2. Copy its link into the form.
3. Open the link in the email.
```

## License

[CC0 1.0](LICENSE). A playbook that you send gets the same license.
