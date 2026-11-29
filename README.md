# Link Decipher

A Chrome extension (Manifest V3) that explains, in plain language, where a link really goes and why it may be dangerous, **before** you click it. It uses deterministic local rules, with no AI and no external threat-intelligence service.

CS 487 Final Project, Startup track. Aye Kyawt Zin (azin2).

## Install (2 minutes)

1. Open `chrome://extensions` and turn on **Developer mode** (top right).
2. Click **Load unpacked** and select the `src/` folder.
3. To use the demo page, open the extension's **Details** and turn on **Allow access to file URLs**.
   Or serve it instead: `cd demo && python3 -m http.server 8000`, then open http://localhost:8000/demo.html.
4. Hover over links, or move to them with Tab. Click the toolbar icon for settings, a "paste a link to check" box, and your list of trusted sites.
   Turn on **Highlight risky links** to outline suspicious (dashed) and dangerous (solid red) links before you hover.
   For the demo, turn on **Show timing** to display analysis latency in each tooltip.

> The two short links in `demo/demo.html` are placeholders. Before you present, make your own bit.ly or tinyurl link
> (for example, to uic.edu) and paste it in, so the live unshortening demo resolves to a real page.

## Project layout

```
src/
  manifest.json   MV3 manifest
  rules.js        Rules engine: a pure function, shared by the extension and the evaluation
  content.js      Hover/focus detection, DOM overlay checks, tooltip (Shadow DOM)
  background.js   Safe short-link resolver (service worker)
  popup.html/js   Settings and manual link checker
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
| Suspicious TLD, many subdomains, credential words on untrusted host | 2 | `.top`, `.xyz`, `.click` |
| Executable download | 2 | `Invoice.pdf.exe` |
| Free hosting, http, shortener, hyphens, odd port, long/encoded URL | 1 | `*.netlify.app`, `bit.ly` |
| `javascript:` link that opens a site | rules applied to that site | `javascript:window.open('https://…')` |
| Tracking redirect (`?url=`, `?q=`, `?u=` …) | follows target | `google.com/url?q=…` → rules applied to the final destination |

Official sites also include the brand's exact name followed by a real country ending (`amazon.de`, `google.co.jp`). Anything between the name and the ending (`amazon-login.de`, `amazon.secure.de`) is flagged, and vanity or abused endings (`.co`, `.io`, `.tk`) don't count as countries.

A scam-heavy ending (`.online`, `.xyz`, `.top` …) is not a warning by itself, since plenty of ordinary sites use these endings. It still adds its 2 points when another sign is present: `mybakery.online` shows nothing, but `secure-login.online/verify` is flagged.

Plain `javascript:void(0)` links and ordinary function calls (`javascript:showMenu()`) are not warnings: normal sites use them for menus, tabs and real close buttons.

Score → level: 0 = no warning signs, 1–2 = caution, 3–5 = suspicious, 6+ = likely dangerous.
The evaluation counts a link as **flagged** when its score is 3 or more.

## Evaluation

```bash
bash eval/get_malicious.sh      # downloads 35 OpenPhish + 15 URLhaus URLs as text (never opens them)
node eval/run_eval.js           # detection rate, false-positive rate, per-rule hits, latency
node eval/run_eval.js --threshold 6
```

Results are written to `eval/results.csv` and `eval/results.json`. If `malicious.txt` is missing, the script falls back to
`synthetic_malicious.txt`. Those are hand-written test cases, **not** a real dataset, so don't report numbers from them.

## Optional features

* **Highlight risky links** (off by default): outlines suspicious and dangerous links on the page without hovering. Links are analyzed only as they scroll near the screen, so large pages stay fast. The page's own styling is saved and restored when the option is turned off.
* **Trusted sites**: links whose final destination is a trusted site (or one of its subdomains) are never flagged. Add sites in the popup, or click **I trust …** after checking a link. Trusting a redirector (e.g. `google.com`) does not trust the sites it forwards to.

## Known limitations (good material for the slides)

* An extension can't do its own DNS lookups, so a public hostname that resolves to a private IP (DNS rebinding) is only caught by Chrome's own protections, not by this extension's rules.
* Brand and TLD lists are hand-maintained. New brands and new TLDs need updates.
* A brand's exact name followed by a real country ending (`amazon.de`, `amazon.co.jp`) is treated as official. Most brands own their country domains, but not every one, so a scammer who registers an unclaimed one (e.g. `chase.pl`) would not be flagged.
* A fake close button is only caught when the link itself, or its inline `onclick` attribute, goes to another site. Click handlers added by page scripts, and close buttons built from `<div>` or `<button>` instead of links, can't be inspected without running page code.
* Pages that rewrite `href` on mousedown (JavaScript redirects) can't be inspected before the click.
* Attackers who know the rules can avoid them, e.g. with a fresh `.com` domain that has no brand name in it.
