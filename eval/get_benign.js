#!/usr/bin/env node
/*
 * Collects benign (legitimate) links for the evaluation -> eval/data/benign-YYYY-MM-DD.tsv
 *
 *   node eval/get_benign.js
 *
 * Categories (each reported separately by run_eval.js):
 *   tranco-top    home pages of the 1,000 most popular sites (Tranco list, https://tranco-list.eu/)
 *   tranco-tail   home pages of 500 random sites ranked 1,001-100,000 (less famous, still real)
 *   real-links    links found on the pages in eval/benign_seeds.txt (news, education, shopping, ...):
 *                 the links people actually click, with trackers, redirects and subdomains
 *   free-hosting  legitimate project sites on free hosting (github.io, vercel.app, netlify.app ...),
 *                 taken from community-curated "awesome" lists; measures the cost of the
 *                 free-hosting warning
 *   short-links   legitimate short links (bit.ly, youtu.be ...) found on the pages above
 *   handpicked    the hand-written eval/benign.txt (trackers, login pages, downloads)
 *
 * Only the text of pages is downloaded (one request per page, no scripts run).
 */
const fs = require('fs');
const path = require('path');
const L = require('./lib.js');
const R = require('../src/rules.js');

const N_TOP = 1000, N_TAIL = 500, TAIL_FROM = 1000, TAIL_TO = 100000;
const PER_SEED = 40, PER_SITE = 5, N_FREE = 100;

// Community-curated lists with many links to real project sites.
const CURATED = [
  'https://raw.githubusercontent.com/sindresorhus/awesome/main/readme.md',
  'https://raw.githubusercontent.com/sorrycc/awesome-javascript/master/README.md',
  'https://raw.githubusercontent.com/avelino/awesome-go/main/README.md',
  'https://raw.githubusercontent.com/vinta/awesome-python/master/README.md',
  'https://raw.githubusercontent.com/enaqx/awesome-react/master/README.md',
  'https://raw.githubusercontent.com/vuejs/awesome-vue/master/README.md',
  'https://raw.githubusercontent.com/awesome-selfhosted/awesome-selfhosted/master/README.md',
  'https://raw.githubusercontent.com/jaywcjlove/awesome-mac/master/README.md',
];

// Same list the extension treats as free hosting.
const FREE = ['github.io', 'herokuapp.com', 'vercel.app', 'netlify.app', 'pages.dev', 'web.app', 'firebaseapp.com',
  'blogspot.com', 'azurewebsites.net', 'appspot.com', 'workers.dev', 'glitch.me', 'repl.co', 'weebly.com',
  'wixsite.com', '000webhostapp.com', 'onrender.com', 'r2.dev'];
const isFree = (u) => { try { const h = new URL(u).hostname; return FREE.some((f) => h.endsWith('.' + f)); } catch (e) { return false; } };
const isShort = (u) => { try { return R.analyze(u).isShortener; } catch (e) { return false; } };

async function tranco() {
  const meta = JSON.parse(await L.fetchText('https://tranco-list.eu/api/lists/date/latest'));
  const csv = await L.fetchText(`https://tranco-list.eu/download/${meta.list_id}/${TAIL_TO}`, { timeoutMs: 60000 });
  const domains = csv.split(/\r?\n/).map((l) => l.split(',')[1]).filter(Boolean).map((d) => d.trim());
  return { id: meta.list_id, top: domains.slice(0, N_TOP), tail: L.sample(domains.slice(TAIL_FROM, TAIL_TO), N_TAIL) };
}

/** All http(s) links in an HTML page, resolved against the page URL. */
function linksIn(html, base) {
  const out = new Set();
  for (const m of html.matchAll(/<a\b[^>]*\bhref\s*=\s*("([^"]*)"|'([^']*)')/gi)) {
    const raw = (m[2] || m[3] || '').replace(/&amp;/g, '&').trim();
    if (!raw || raw.startsWith('#') || /^(javascript|mailto|tel):/i.test(raw)) continue;
    try { const u = new URL(raw, base); if (/^https?:$/.test(u.protocol)) { u.hash = ''; out.add(u.href); } } catch (e) { /* skip */ }
  }
  return [...out];
}

(async () => {
  const rows = [];
  const notes = [];
  const add = (category, urls) => { for (const url of urls) rows.push({ category, url }); };

  // 1. Popular sites (home pages)
  try {
    const t = await tranco();
    add('tranco-top', t.top.map((d) => `https://${d}/`));
    add('tranco-tail', t.tail.map((d) => `https://${d}/`));
    notes.push(`Tranco list ${t.id}: ${t.top.length} top + ${t.tail.length} random from ranks ${TAIL_FROM + 1}-${TAIL_TO}`);
  } catch (e) { notes.push(`Tranco: failed (${e.message})`); }

  // 2. Real links from seed pages
  const seeds = fs.readFileSync(path.join(__dirname, 'benign_seeds.txt'), 'utf8').split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
  const real = [], shorts = new Set(), failed = [];
  for (const seed of seeds) {
    try {
      const links = linksIn(await L.fetchText(seed), seed);
      links.filter(isShort).forEach((u) => shorts.add(u));
      real.push(...L.capPerSite(L.sample(links.filter((u) => !isShort(u)), Infinity), PER_SITE * 4).slice(0, PER_SEED));
    } catch (e) { failed.push(`${new URL(seed).hostname} (${e.message})`); }
  }
  add('real-links', [...new Set(real)]);
  notes.push(`Real links: ${new Set(real).size} from ${seeds.length - failed.length} of ${seeds.length} seed pages` + (failed.length ? `; skipped: ${failed.join(', ')}` : ''));

  // 3. Legitimate free-hosted project sites + more short links, from curated lists
  const free = new Set();
  for (const list of CURATED) {
    try {
      const md = await L.fetchText(list);
      for (const m of md.matchAll(/https?:\/\/[^\s)\]>"'`]+/g)) {
        const u = m[0].replace(/[.,;:]+$/, '');
        if (!L.isHttpUrl(u)) continue;
        if (isFree(u)) free.add(u);
        else if (isShort(u)) shorts.add(u);
      }
    } catch (e) { notes.push(`Curated list skipped: ${list} (${e.message})`); }
  }
  const freePicked = L.sample(L.capPerSite([...free], 1), N_FREE);
  add('free-hosting', freePicked);
  add('short-links', [...shorts]);
  notes.push(`Free-hosted project sites: ${freePicked.length} (of ${free.size}, one per site); short links: ${shorts.size}`);

  // 4. The hand-written list
  const hand = fs.readFileSync(path.join(__dirname, 'benign.txt'), 'utf8').split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
  add('handpicked', hand);

  // Same link only once (first category wins)
  const seen = new Set();
  const unique = rows.filter((r) => !seen.has(r.url) && seen.add(r.url));
  const file = L.writeDataset(`benign-${L.today()}.tsv`, [
    `Benign links collected ${L.today()} (UTC). Format: <category>\\t<url>. Read by eval/run_eval.js.`,
    ...notes,
  ], unique, { defangUrls: false });
  notes.forEach((n) => console.log(n));
  const counts = unique.reduce((o, r) => ((o[r.category] = (o[r.category] || 0) + 1), o), {});
  console.log(`Wrote ${file} (${unique.length} links)`, counts);
})().catch((e) => { console.error(e.message); process.exit(1); });
