#!/usr/bin/env node
/*
 * Collects a fresh sample of malicious links for the evaluation.
 *
 *   node eval/get_malicious.js                  -> eval/data/malicious-YYYY-MM-DD.tsv
 *   N_PHISH=300 N_MALWARE=100 PER_SITE=3 node eval/get_malicious.js
 *
 * Sources (downloaded as TEXT and never opened):
 *   OpenPhish community feed   https://openphish.com/feed.txt               (phishing)
 *   URLhaus recent URLs API    https://urlhaus-api.abuse.ch/v1/urls/recent/ (malware; needs a free
 *                              Auth-Key in eval/.env as URLHAUS_AUTH_KEY=..., see README)
 *
 * Everything is processed in memory: no raw feed files are written, and the saved links are
 * defanged (hxxps://evil[.]com), so macOS / antivirus don't flag the project folder.
 * At most PER_SITE links are kept per site, so one phishing kit with 50 links on one host
 * doesn't dominate the results. Run it on 2-3 different days: each day gets its own file and
 * run_eval.js combines them.
 */
const L = require('./lib.js');

const N_PHISH = Number(process.env.N_PHISH || 300);
const N_MALWARE = Number(process.env.N_MALWARE || 100);
const PER_SITE = Number(process.env.PER_SITE || 3);

async function openphish() {
  const text = await L.fetchText('https://openphish.com/feed.txt');
  return text.split('\n').map((l) => l.trim()).filter(L.isHttpUrl);
}

async function urlhaus(key) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 30000);
  try {
    const res = await fetch('https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/', { headers: { 'Auth-Key': key }, signal: ctrl.signal });
    if (!res.ok) throw new Error(`HTTP ${res.status}${res.status === 401 || res.status === 403 ? ' (wrong or missing Auth-Key?)' : ''}`);
    const j = await res.json();
    if (j.query_status !== 'ok') throw new Error('URLhaus answered: ' + j.query_status);
    return j.urls.map((u) => u.url).filter(L.isHttpUrl);
  } finally {
    clearTimeout(timer);
  }
}

(async () => {
  const rows = [];
  const notes = [];

  const phish = L.capPerSite(L.sample(await openphish(), Infinity), PER_SITE);
  const phishPicked = L.sample(phish, N_PHISH);
  rows.push(...phishPicked.map((url) => ({ category: 'openphish', url })));
  notes.push(`OpenPhish: ${phishPicked.length} links (of ${phish.length} after max ${PER_SITE} per site)`);

  const key = L.readEnvKey('URLHAUS_AUTH_KEY');
  if (!key) {
    notes.push('URLhaus: skipped (no URLHAUS_AUTH_KEY in eval/.env)');
  } else {
    try {
      const mal = L.capPerSite(L.sample(await urlhaus(key), Infinity), PER_SITE);
      const malPicked = L.sample(mal, N_MALWARE);
      rows.push(...malPicked.map((url) => ({ category: 'urlhaus', url })));
      notes.push(`URLhaus: ${malPicked.length} links (of ${mal.length} after max ${PER_SITE} per site)`);
    } catch (e) {
      notes.push(`URLhaus: failed (${e.message})`);
    }
  }

  const file = L.writeDataset(`malicious-${L.today()}.tsv`, [
    `Malicious links collected ${L.today()} (UTC). DEFANGED: hxxp and [.] - never open them.`,
    'Format: <category>\\t<url>. Read by eval/run_eval.js.',
    ...notes,
  ], rows, { defangUrls: true });
  notes.forEach((n) => console.log(n));
  console.log(`Wrote ${file} (${rows.length} links, defanged)`);
})().catch((e) => { console.error(e.message); process.exit(1); });
