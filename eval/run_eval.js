#!/usr/bin/env node
/*
 * Evaluation: runs the exact same rules engine the extension uses over
 * labeled URL lists and reports detection rate, false-positive rate,
 * per-rule hit counts, and analysis latency.
 *
 *   node eval/run_eval.js                 # threshold = "suspicious" (score >= 3)
 *   node eval/run_eval.js --threshold 6   # only "likely dangerous" counts as flagged
 */
const fs = require('fs');
const path = require('path');
const R = require('../src/rules.js');

const args = process.argv.slice(2);
const thIdx = args.indexOf('--threshold');
const THRESHOLD = thIdx >= 0 ? Number(args[thIdx + 1]) : 3;
const dir = __dirname;

function load(file) {
  const p = path.join(dir, file);
  if (!fs.existsSync(p)) return [];
  return fs.readFileSync(p, 'utf8').split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
}

const sets = { malicious: load('malicious.txt'), benign: load('benign.txt') };
if (!sets.malicious.length) {
  console.error('No eval/malicious.txt found — run: bash eval/get_malicious.sh  (falling back to eval/synthetic_malicious.txt)');
  sets.malicious = load('synthetic_malicious.txt');
}

// warm up the JIT so timings reflect steady state
for (let i = 0; i < 200; i++) R.analyze(sets.benign[i % sets.benign.length]);

const rows = [];
const ruleHits = { malicious: {}, benign: {} };
const times = [];
for (const label of ['malicious', 'benign']) {
  for (const url of sets[label]) {
    const REPS = 50;
    const t0 = process.hrtime.bigint();
    let a;
    for (let i = 0; i < REPS; i++) a = R.analyze(url);
    const us = Number(process.hrtime.bigint() - t0) / 1000 / REPS;
    times.push(us);
    const flagged = a.score >= THRESHOLD;
    for (const r of a.reasons) if (r.points > 0) ruleHits[label][r.id] = (ruleHits[label][r.id] || 0) + 1;
    rows.push({ label, url, score: a.score, level: a.level, flagged, us, rules: a.reasons.filter((r) => r.points > 0).map((r) => r.id).join('|') });
  }
}

const tp = rows.filter((r) => r.label === 'malicious' && r.flagged).length;
const fn = rows.filter((r) => r.label === 'malicious' && !r.flagged).length;
const fp = rows.filter((r) => r.label === 'benign' && r.flagged).length;
const tn = rows.filter((r) => r.label === 'benign' && !r.flagged).length;
const pct = (x) => (100 * x).toFixed(1) + '%';
times.sort((a, b) => a - b);
const mean = times.reduce((s, x) => s + x, 0) / times.length;
const p95 = times[Math.floor(times.length * 0.95)];

const levelCounts = (label) => ['none', 'caution', 'suspicious', 'danger'].map((l) => `${l}=${rows.filter((r) => r.label === label && r.level === l).length}`).join('  ');

const summary = {
  threshold: THRESHOLD,
  malicious: sets.malicious.length,
  benign: sets.benign.length,
  tp, fn, fp, tn,
  detectionRate: tp / (tp + fn),
  falsePositiveRate: fp / (fp + tn),
  precision: tp / Math.max(1, tp + fp),
  meanMicroseconds: mean,
  p95Microseconds: p95,
  ruleHits,
};

console.log(`\n=== Inspect Hidden Links — evaluation (flag if score >= ${THRESHOLD}) ===`);
console.log(`Malicious URLs: ${sets.malicious.length}   Benign URLs: ${sets.benign.length}`);
console.log(`\n                 flagged   not flagged`);
console.log(`  malicious      ${String(tp).padStart(5)}     ${String(fn).padStart(5)}`);
console.log(`  benign         ${String(fp).padStart(5)}     ${String(tn).padStart(5)}`);
console.log(`\nDetection rate (recall): ${pct(summary.detectionRate)}`);
console.log(`False positive rate:     ${pct(summary.falsePositiveRate)}`);
console.log(`Precision:               ${pct(summary.precision)}`);
console.log(`\nLevels (malicious): ${levelCounts('malicious')}`);
console.log(`Levels (benign):    ${levelCounts('benign')}`);
console.log(`\nAnalysis time per link: mean ${mean.toFixed(1)} µs, p95 ${p95.toFixed(1)} µs`);
const top = (o) => Object.entries(o).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k}:${v}`).join('  ');
console.log(`\nRule hits (malicious): ${top(ruleHits.malicious)}`);
console.log(`Rule hits (benign):    ${top(ruleHits.benign)}`);

const missed = rows.filter((r) => r.label === 'malicious' && !r.flagged);
const falsePos = rows.filter((r) => r.label === 'benign' && r.flagged);
if (missed.length) console.log(`\nMissed malicious:\n  ${missed.map((r) => `[${r.score}] ${r.url}`).join('\n  ')}`);
if (falsePos.length) console.log(`\nFalse positives:\n  ${falsePos.map((r) => `[${r.score}] ${r.url}  (${r.rules})`).join('\n  ')}`);

const csv = ['label,score,level,flagged,microseconds,rules,url']
  .concat(rows.map((r) => [r.label, r.score, r.level, r.flagged, r.us.toFixed(2), r.rules, JSON.stringify(r.url)].join(',')))
  .join('\n');
fs.writeFileSync(path.join(dir, 'results.csv'), csv);
fs.writeFileSync(path.join(dir, 'results.json'), JSON.stringify(summary, null, 2));
console.log('\nWrote eval/results.csv and eval/results.json\n');
