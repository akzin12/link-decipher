# Link Decipher

A Chrome extension (Manifest V3) that explains, in plain language, where a link really goes and why it may be dangerous, **before** you click it. It uses deterministic local rules, with no AI and no external threat-intelligence service.

CS 487 Final Project, Startup track. Aye Kyawt Zin (azin2).

## Install (2 minutes)

1. Open `chrome://extensions` and turn on **Developer mode** (top right).
2. Click **Load unpacked** and select the `src/` folder.
3. To use the demo page, open the extension's **Details** and turn on **Allow access to file URLs**.
   Or serve it instead: `cd demo && python3 -m http.server 8000`, then open http://localhost:8000/demo.html.
4. Hover over links, or move to them with Tab. Click the toolbar icon for settings, a "paste a link to check" box, and your list of trusted sites.
   The hovered link is outlined in the colour of its warning (**Highlight links on hover**, checked by default); uncheck it for tooltips only.
   In a small frame (such as an ad) where the full tooltip doesn't fit, only a badge is shown: **click the badge** for the details.
   For the demo, turn on **Show timing** to display analysis latency in each tooltip.

> The two short links in `demo/demo.html` are real: the bit.ly link goes to cs.uic.edu and the tinyurl link to uic.edu,
> so the live unshortening demo resolves to a real page. Check they still work before you present.

## Project layout

```
src/
  manifest.json   MV3 manifest
  rules.js        Rules engine: a pure function, shared by the extension and the evaluation
  content.js      Hover/focus detection, DOM overlay checks, tooltip (Shadow DOM)
  background.js   Safe short-link resolver (service worker)
  popup.html/js   Settings and manual link checker
rules/            Downloadable rule updates: additions.json, build_rules_update.js, rules-update.json
demo/demo.html    Demo page covering every rule, plus a 5,000-link stress test
eval/             Evaluation: benign.txt, get_malicious.sh, run_eval.js
test/             Unit tests (node --test test/*.test.js)
```

## Architecture

```
 web page (untouched)            content script (isolated world)             background service worker
 ───────────────────   hover →   ───────────────────────────────    short   ─────────────────────────────
  <a href=...>                    read href + visible text           links   HEAD (GET fallback, body never read), no cookies/referrer
                                  rules.js analyze()  (~0.1 ms)    ───────→  ≤ 5 hops, 4 s timeout
                                  DOM checks (invisible/overlay)             private IPs blocked by DNR
                                  tooltip in closed Shadow DOM    ←───────  returns redirect chain
```

* **Delegated events**: there is one listener per page, not one per link, so a page with 5,000 links costs nothing until you hover.
* **No page scripts run, and no page content is downloaded.** The content script runs in Chrome's isolated world and only reads `href` and text. The resolver sends `HEAD` requests, which return headers and no body. If a shortener rejects `HEAD` (403/405/501), it retries once with `GET` and aborts the request as soon as the headers arrive, so the page body is never read.
* **SSRF guard**: each hop is checked against private, loopback and link-local ranges. MV3 `webRequest` can only observe, so by the time it sees a bad hop the request may already be in flight. A `declarativeNetRequest` session rule therefore makes Chrome block the extension's own requests to private ranges (verified in testing: the private target received **zero** requests).

## Rules

| Rule | Points | Example |
|---|---|---|
| Link text shows a different domain than the href | 6 | text `www.chase.com` → `chase-alerts.top` |
| On the downloaded list of reported phishing sites (only after a rule update) | 6 | a host from the OpenPhish feed |
| `@` in the URL (userinfo trick) | 6 | `paypal.com@evil.cc` |
| Look-alike brand domain (homoglyphs, 1 edit away with the same first letter) | 6 | `paypa1.com`, `arnazon-orders.com` |
| `data:` link | 6 | page embedded in the link |
| Fake close / skip-ad button that opens another site | 6 | `✕` linking to `pc-cleaner-offer.top` |
| Close button whose inline `onclick` opens another site | 5 | `Skip ad` + `window.open(...)` |
| `javascript:` link with encoded/hidden code | 3 | `javascript:eval(atob(...))` |
| Brand name in the host of an unrelated site | 5 | `secure-paypal.account-update.xyz` |
| Invisible link over page content (opacity < 0.1) | 5 | clickjacking overlay |
| Bare IP address | 4 | `http://185.243.115.84/login.php` |
| International address mixing alphabets (e.g. Cyrillic + Latin) | 4 | `xn--pple-43d.com` (аpple) |
| Brand in path + login words | 3 | `site.com/paypal/login` |
| Free hosting: anyone can publish a page there (github.io included) | 3 | `*.github.io`, `*.pages.dev`, `*.netlify.app` |
| Suspicious TLD, many subdomains, credential words on untrusted host | 2 | `.top`, `.xyz`, `.click` |
| Executable download | 2 | `Invoice.pdf.exe` |
| Brand name + a country ending not on the brand's list ("can't confirm") | 1 | `chase.pl` |
| http, shortener, hyphens, odd port, long/encoded URL | 1 | `bit.ly` |
| `javascript:` link that opens a site | rules applied to that site | `javascript:window.open('https://…')` |
| Tracking redirect (`?url=`, `?q=`, `?u=` …) | follows target | `google.com/url?q=…` → rules applied to the final destination |

A brand's exact name followed by a real country ending (`amazon.pl`, `chase.pl`) is not treated as impersonation, but it gets a
**Caution** note, unless the domain is on the brand's own list (`amazon.co.uk`, `dhl.de`): Link Decipher can't confirm that the
company owns its name in that country, so it asks you to check that the country matches the site you came from. The note is
dropped when it's consistent: the page you're on has the same country ending, or belongs to the same company. Anything between
the name and the ending (`amazon-login.de`, `amazon.secure.de`) is flagged, and vanity or abused endings (`.co`, `.io`, `.tk`)
don't count as countries.

A short link that fully resolves to a destination with no warning signs shows **No warning signs** ("Short link to uic.edu").
Link text that names a domain in the redirect path (e.g. "bit.ly link to UIC") isn't treated as a mismatch.

Links back to the site you're on aren't warned about: on minesweeper.online, a link to minesweeper.online gets no score
(not even for its `.online` ending), and a link that only passes through the site is judged by its destination. Signs that
the site itself impersonates someone still warn (look-alike or brand-name domain, reported phishing host, `@` trick, mixed
alphabets, text mismatch, executable download), so a phishing page's own links stay flagged. Each GitHub Pages site counts
as its own site.

Plain `javascript:void(0)` links and ordinary function calls (`javascript:showMenu()`) are not warnings: normal sites use them for menus, tabs and real close buttons.

Score → level: 0 = no warning signs, 1–2 = caution, 3–5 = suspicious, 6+ = likely dangerous.
The evaluation counts a link as **flagged** when its score is 3 or more.

## Evaluation

URLhaus now requires a free Auth-Key. Create one at https://auth.abuse.ch/, then
`cp eval/.env.example eval/.env` and paste it after `URLHAUS_AUTH_KEY=`. `eval/.env` is git-ignored.
Without a key the script still runs, using OpenPhish only.

```bash
bash eval/get_malicious.sh      # downloads 35 OpenPhish + 15 URLhaus URLs as text (never opens them)
node eval/run_eval.js           # detection rate, false-positive rate, per-rule hits, latency
node eval/run_eval.js --threshold 6
```

Results are written to `eval/results.csv` and `eval/results.json`. If `malicious.txt` is missing, the script falls back to
`synthetic_malicious.txt`. Those are hand-written test cases, **not** a real dataset, so don't report numbers from them.

## Optional features

* **Highlight links on hover** (popup checkbox, checked by default): outlines the link you point at in the colour of its tooltip: solid red = likely dangerous, dashed red = suspicious, dotted amber = caution, green = real close button. The outline comes from the tooltip's own final result (after unshortening too), so the two always agree, and it is removed when the pointer leaves. Unchecked, only tooltips are shown, and real close buttons stay quiet. A close button counts as real when it stays on the page (`javascript:void(0)` or `#`, with no inline `onclick` that opens another page). Handlers added by page scripts can't be seen, so green means "doesn't link anywhere", not a guarantee. The page's own styling is saved and restored.
* **Small frames**: when the full tooltip can't be shown completely (typically inside an ad frame), only a badge appears, e.g. "⚠ Likely dangerous · Click for details". **Clicking the badge** opens the full details over the frame, with a **Close** button; **Esc** or a click outside also closes them. The click on the badge isn't passed to the page, so an ad doesn't count it. The badge disappears as soon as the cursor is anywhere other than the link, the badge, or the narrow strip of gap leading from the link to the badge. The cursor position is checked on every mouse move, because Chrome doesn't always send enter/leave events (e.g. when the cursor leaves an iframe). Sizes are measured with `visualViewport`, which also follows pinch-zoom.
* **Trusted sites**: links whose final destination is a trusted site (or one of its subdomains) are never flagged. Add sites in the popup, or click **I trust …** after checking a link. Trusting a redirector (e.g. `google.com`) does not trust the sites it forwards to.

* **Rule updates** (popup → *Rule updates*): **Fetch latest rules** downloads the rules file now, and **Update rules automatically** checks it once a day (off by default). The file is data only (extra brands, shorteners, endings, words, and hosts from the OpenPhish feed), never code. It can only add to the built-in lists. Every download is validated, and a bad file is rejected and changes nothing. **Use built-in only** removes downloaded rules.

### Publishing rule updates

```bash
node rules/build_rules_update.js      # rules/additions.json + current OpenPhish hosts -> rules/rules-update.json
```

The extension downloads the file from one fixed address, set as `RULES_URL` in `src/background.js`:
`https://raw.githubusercontent.com/akzin12/link-decipher/master/rules/rules-update.json`.
Commit and push `rules/rules-update.json`; updates start working once the repository is public. Until then the popup
says "Rule updates aren't published yet."
Before adding a brand to `additions.json`, check for false alarms: names that are also common words
(stripe, discord, booking) flag sites like `discard.com` or `strike.com`.

Don't evaluate with an update applied: its reported-phishing list comes from the same feed as `eval/malicious.txt`.
`run_eval.js` uses only the built-in rules.

## Known limitations (good material for the slides)

* An extension can't do its own DNS lookups, so a public hostname that resolves to a private IP (DNS rebinding) is only caught by Chrome's own protections, not by this extension's rules.
* Brand and TLD lists are hand-maintained. New brands and new TLDs need updates.
* A brand's name with a country ending (`chase.pl`) only gets a **Caution** note, because the extension can't know which country domains each company owns. A scammer who registers an unclaimed one is not flagged as dangerous.
* Free hosting is **Suspicious** on its own, so legitimate GitHub Pages, Vercel or Netlify sites are warned about too. Add sites you know to **Trusted sites**. `benign.txt` contains no such sites, so the false-positive rate doesn't measure this.
* A fake close button is only caught when the link itself, or its inline `onclick` attribute, goes to another site. Click handlers added by page scripts, and close buttons built from `<div>` or `<button>` instead of links, can't be inspected without running page code.
* Pages that rewrite `href` on mousedown (JavaScript redirects) can't be inspected before the click.
* Attackers who know the rules can avoid them, e.g. with a fresh `.com` domain that has no brand name in it.
