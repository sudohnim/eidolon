# Remove a page from search and archives

Work in this order, because a search result comes back while the page exists.

## 1. The page

1. Ask if the website belongs to the user.
2. If yes, remove the facts, or the page.
3. If no, write a short message to the owner. Name the page, the facts and the request. The user sends it.

## 2. The search result

- **The page still shows an address, a phone number, an email address or an ID number**: "Results about you" at https://myactivity.google.com/results-about-you. The user needs a Google account. It also warns about new results.
- **The same, without that tool, or for another person who agreed**: the form at https://support.google.com/websearch/answer/9673730. It needs the link of each page and a picture of the screen.
- **The page is gone or changed, but the result shows the old text**: https://support.google.com/webmasters/answer/7041154.
- **The user lives in the EU, the EEA or the UK**: the right to be forgotten, at https://support.google.com/legal/answer/10769224.

Google removes only the result. The page stays, and other search engines show it.
Google often refuses pages of the news, of schools and of the government.

## 3. The copies

- **Internet Archive**: it has no form. The owner of a website writes to info@archive.org, with the links and the time that the copies cover. It makes no promise.
- **Common Crawl**, which companies use to train AI: only the owner of a website can stop new copies, with these lines in `robots.txt`. The copies that exist stay, so no scan closes this leak.

```
User-agent: CCBot
Disallow: /
```
