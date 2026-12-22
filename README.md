# Email Header Analyzer

**Live:** https://mirmueezakhtar.github.io/email-header-analyzer/

The name and address you see in an email can be written by anyone. The headers behind it show which servers handled the message and whether your mail provider could confirm the sender. They are just hard to read. Paste them here and you get a plain answer: *sender looks real*, *not clear* or *probably fake*, with the reasons.

Headers contain addresses and server names, so the page does not send them anywhere. A Content Security Policy blocks all outside connections, and it works offline.

Two example buttons on the page show a fake bank message and a real newsletter. The page also explains where to find the headers in Gmail, Outlook, Yahoo, Apple Mail and Thunderbird. You can open an `.eml` file too.

## What it checks

| Check | Why |
|---|---|
| DMARC, DKIM, SPF | did your provider confirm the domain in the From line? |
| Name against address | "Meezan Bank" written from another domain |
| An address inside the name | `"ceo@company.com" <x@other.top>`, phones show only the name |
| Lookalike domains | `paypa1.com`, `rnicrosoft.com`, foreign letters, `hbl-verify.top` |
| Reply-To | answers to a "company" go to a Gmail account |
| Route and times | every server with its delay, times that run backwards |
| Smaller signs | no Message-ID, two From lines, sent by a PHP script |

The three abbreviations, short:

- **SPF**: is this server allowed to send for the domain?
- **DKIM**: does the signature of the domain fit the message?
- **DMARC**: does one of them belong to the address you actually see? This one matters most.

A forwarded message often breaks SPF while DKIM is still fine. If DMARC passed, the page does not call that fake.

## Limitations

- It trusts the first `Authentication-Results` header, the one your own provider writes. If somebody sends you pasted headers, they can be edited.
- "Sender looks real" means the domain is confirmed. The account behind it can still be hacked, and a scammer can own a correctly configured domain.
- Lines below the first trusted server can be invented by the sender.
- The brand list has 22 names, with banks and services from Pakistan. Others are not recognised.
- No lookups of IP addresses or blocklists, because the page does not talk to other servers.

For a full view of delays [Google's Messageheader](https://toolbox.googleapps.com/apps/messageheader/) is good, but it processes the headers on a server and does not give a verdict.

## Files

```
headers.js   parsing and all checks, no page code
samples.js   the two examples (made up, reserved addresses)
app.js       the page
tests/       node --test
```

Run it locally with `python -m http.server 8000`.

## License

MIT
