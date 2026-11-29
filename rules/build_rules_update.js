#!/usr/bin/env node
/*
 * Builds rules/rules-update.json, the file the extension downloads with
 * "Fetch latest rules" / "Update rules automatically".
 *
 *   node rules/build_rules_update.js            additions.json + fresh OpenPhish hosts
 *   node rules/build_rules_update.js --no-feed  additions.json only
 *
 * Then commit and push rules/rules-update.json, and set the extension's
 * "Rules source" to its raw URL, e.g.
 *   https://raw.githubusercontent.com/<user>/<repo>/main/rules/rules-update.json
 *
 * The output is checked with the same validator the extension uses.
 * Note: don't evaluate with an update applied. Its knownPhishing list comes from
 * the same feed as eval/malicious.txt, so detection numbers would be meaningless.
 */
const fs = require('fs');
const path = require('path');
const R = require('../src/rules.js');

const DIR = __dirname;
const OUT = path.join(DIR, 'rules-update.json');
const useFeed = !process.argv.includes('--no-feed');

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
  const v = R.validateRuleUpdate(file);
  if (!v.ok) throw new Error('Invalid rules file: ' + v.error);
  file.add.knownPhishing = v.clean.add.knownPhishing; // drop shared platforms / brand sites the validator filters out

  fs.writeFileSync(OUT, JSON.stringify(file, null, 1) + '\n');
  console.log(`Wrote ${path.relative(process.cwd(), OUT)}  version ${file.version}`, v.counts);
})().catch((e) => { console.error(e.message); process.exit(1); });
