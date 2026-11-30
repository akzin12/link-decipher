#!/usr/bin/env node
/*
 * Builds rules/rules-update.json, the file the extension downloads with
 * "Fetch latest rules" / "Update rules automatically".
 *
 *   node rules/build_rules_update.js            additions.json + fresh OpenPhish hosts + fresh Public Suffix List
 *   node rules/build_rules_update.js --no-feed  without the OpenPhish hosts
 *   node rules/build_rules_update.js --no-psl   without the Public Suffix List (the extension keeps its bundled copy)
 *
 * Then commit and push rules/rules-update.json. The extension downloads it from the
 * fixed RULES_URL in src/background.js (works once the GitHub repository is public).
 *
 * The Public Suffix List in the file replaces the copy bundled in src/psl.js, so a rule
 * update keeps the list of site endings current without a new extension release.
 * To refresh the bundled copy itself, run: node rules/build_psl.js
 *
 * The output is checked with the same validator the extension uses.
 * Note: don't evaluate with an update applied. Its knownPhishing list comes from
 * the same feed as eval/malicious.txt, so detection numbers would be meaningless.
 */
const fs = require('fs');
const path = require('path');
const R = require('../src/rules.js');
const PSL = require('./build_psl.js');

const DIR = __dirname;
const OUT = path.join(DIR, 'rules-update.json');
const useFeed = !process.argv.includes('--no-feed');
const usePsl = !process.argv.includes('--no-psl');

(async () => {
  const additions = JSON.parse(fs.readFileSync(path.join(DIR, 'additions.json'), 'utf8'));
  delete additions._comment;

  let knownPhishing = [];
  if (useFeed) {
    const res = await fetch('https://openphish.com/feed.txt');
    if (!res.ok) throw new Error(`OpenPhish answered HTTP ${res.status}`);
    const hosts = new Set();
    for (const line of (await res.text()).split('\n')) {
      try { hosts.add(new URL(line.trim()).hostname.toLowerCase()); } catch (e) { /* skip */ }
    }
    knownPhishing = [...hosts].filter((h) => !/^\d+(\.\d+){3}$/.test(h)).sort();
  }

  // Version: date + counter, bumped if the same day's file already exists.
  const today = new Date().toISOString().slice(0, 10);
  let n = 1;
  try {
    const prev = JSON.parse(fs.readFileSync(OUT, 'utf8'));
    const m = String(prev.version).match(/^(\d{4}-\d{2}-\d{2})\.(\d+)$/);
    if (m && m[1] === today) n = +m[2] + 1;
  } catch (e) { /* first build */ }

  const file = { format: 1, version: `${today}.${n}`, published: today, add: { ...additions, knownPhishing } };
  if (usePsl) file.psl = { version: today, ...(await PSL.downloadPsl()) };

  const v = R.validateRuleUpdate(file);
  if (!v.ok) throw new Error('Invalid rules file: ' + v.error);
  file.add.knownPhishing = v.clean.add.knownPhishing; // drop shared platforms / brand sites the validator filters out

  // The "add" block stays readable (one entry per line); the large suffix list goes on one line per group.
  const json = JSON.stringify(file, (k, val) => (k === 'psl' ? '__PSL__' : val), 1)
    .replace('"__PSL__"', JSON.stringify(file.psl || null));
  fs.writeFileSync(OUT, (usePsl ? json : JSON.stringify(file, null, 1)) + '\n');
  console.log(`Wrote ${path.relative(process.cwd(), OUT)}  version ${file.version}`, v.counts);
})().catch((e) => { console.error(e.message); process.exit(1); });
