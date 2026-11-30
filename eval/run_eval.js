#!/usr/bin/env node
/*
 * Evaluation: runs the exact same rules engine the extension uses (built-in rules only, no
 * rule update applied) over labeled link datasets and writes a report.
 *
 *   node eval/run_eval.js                  headline threshold: score >= 3 ("Suspicious")
 *   node eval/run_eval.js --threshold 6    headline threshold: "Likely dangerous" only
 *   node eval/run_eval.js --date 2026-11-30   only the dataset files of that day
 *
 * Data (see eval/lib.js for the format):
 *   eval/data/malicious-*.tsv   from eval/get_malicious.js (defanged; all days combined)
 *   eval/data/benign-*.tsv      from eval/get_benign.js
 *   eval/hard_cases.tsv         hand-written evasion attempts, reported separately
 * Falls back to eval/malicious.txt / eval/synthetic_malicious.txt and eval/benign.txt.
 *
 * Output: eval/results/report.md (tables for the slides), eval/results/results.csv (one row
 * per link, malicious links defanged) and eval/results/summary.json.
 */
const fs = require('fs');
const path = require('path');
const R = require('../src/rules.js');
const L = require('./lib.js');

const args = process.argv.slice(2);
const argVal = (name, dflt) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : dflt; };
const THRESHOLD = Number(argVal('--threshold', 3));
const DATE = argVal('--date', '');
const DIR = __dirname;
const OUT = path.join(DIR, 'results');

// ------------------------------------------------------------ load data
function readLines(file, category) {
  const p = path.join(DIR, file);
  if (!fs.existsSync(p)) return [];
  return fs.readFileSync(p, 'utf8').split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'))
    .map((l) => (l.includes('\t') ? { category: l.split('\t')[0], url: L.refang(l.split('\t')[1]) } : { category, url: L.refang(l) }));
}
const byDate = (rows) => (DATE ? rows.filter((r) => r.file.includes(DATE)) : rows);
const notes = [];

let malicious = byDate(L.readDatasets('malicious'));
if (!malicious.length) {
  malicious = readLines('malicious.txt', 'legacy');
  if (!malicious.length) {
    malicious = readLines('synthetic_malicious.txt', 'synthetic');
    notes.push('No collected malicious data: using the SYNTHETIC test cases. Do not report these numbers. Run: node eval/get_malicious.js');
  }
}
let benign = byDate(L.readDatasets('benign'));
if (!benign.length) {
  benign = readLines('benign.txt', 'handpicked');
  notes.push('No collected benign data: using only eval/benign.txt (50 links). Run: node eval/get_benign.js');
}
const hard = readLines('hard_cases.tsv', 'hard');

const dedupe = (rows) => { const s = new Set(); return rows.filter((r) => L.isHttpUrl(r.url) && !s.has(r.url) && s.add(r.url)); };
malicious = dedupe(malicious);
benign = dedupe(benign);

// ------------------------------------------------------------ analyze
const base = (id) => id.replace(/^(fwd|res):/, '');
function analyzeAll(rows, label) {
  return rows.map((r) => {
    const a = R.analyze(r.url);
    const reasons = a.reasons.filter((x) => x.points > 0);
    return { ...r, label, score: a.score, level: a.level, reasons, rules: [...new Set(reasons.map((x) => base(x.id)))] };
  });
}
const M = analyzeAll(malicious, 'malicious');
const B = analyzeAll(benign, 'benign');
const H = analyzeAll(hard, 'hard');

// Timing: steady state, on a sample of links
const timingSample = L.sample(malicious.concat(benign), 400).map((r) => r.url);
for (let i = 0; i < 500; i++) R.analyze(timingSample[i % timingSample.length]);
const times = timingSample.map((u) => { const t0 = process.hrtime.bigint(); for (let i = 0; i < 20; i++) R.analyze(u); return Number(process.hrtime.bigint() - t0) / 1000 / 20; }).sort((a, b) => a - b);
const meanUs = times.reduce((s, x) => s + x, 0) / times.length;
const p95Us = times[Math.floor(times.length * 0.95)];

// ------------------------------------------------------------ metrics
const pct = (x) => (Number.isFinite(x) ? (100 * x).toFixed(1) + '%' : '–');
function metrics(flag, mal = M, ben = B) {
  const tp = mal.filter(flag).length, fp = ben.filter(flag).length;
  const fn = mal.length - tp, tn = ben.length - fp;
  return { tp, fn, fp, tn, recall: tp / (tp + fn), fpr: fp / (fp + tn), precision: tp / (tp + fp) };
}
const at = (th) => (r) => r.score >= th;
const headline = metrics(at(THRESHOLD));
const dangerOnly = metrics(at(6));

const sweep = [];
for (let th = 1; th <= 12; th++) sweep.push({ th, ...metrics(at(th)) });

const groupBy = (rows) => rows.reduce((o, r) => ((o[r.category] = o[r.category] || []).push(r), o), {});
const levelsOf = (rows) => ['none', 'caution', 'suspicious', 'danger'].map((l) => rows.filter((r) => r.level === l).length);

// Rules: how often each fires on malicious vs benign links, and how many false alarms it is part of
const ruleIds = [...new Set(M.concat(B).flatMap((r) => r.rules))].sort();
const ruleTable = ruleIds.map((id) => ({
  id,
  mal: M.filter((r) => r.rules.includes(id)).length,
  ben: B.filter((r) => r.rules.includes(id)).length,
  fpWith: B.filter((r) => r.score >= THRESHOLD && r.rules.includes(id)).length,
  tpOnlyBecause: M.filter((r) => r.score >= THRESHOLD && r.rules.includes(id) &&
    r.score - r.reasons.filter((x) => base(x.id) === id).reduce((s, x) => s + x.points, 0) < THRESHOLD).length,
})).sort((a, b) => b.mal - a.mal || b.ben - a.ben);

// Ablation: remove one rule's points at a time
const without = (id) => (r) => r.score - r.reasons.filter((x) => base(x.id) === id).reduce((s, x) => s + x.points, 0) >= THRESHOLD;
const ablation = ruleIds.map((id) => ({ id, ...metrics(without(id)) }))
  .map((a) => ({ ...a, dRecall: a.recall - headline.recall, dFpr: a.fpr - headline.fpr }))
  .sort((a, b) => a.dRecall - b.dRecall || b.dFpr - a.dFpr);

// Baselines
const has = (id) => (r) => r.rules.includes(id);
const baselines = [
  { name: 'Link Decipher (score ≥ ' + THRESHOLD + ')', ...headline },
  { name: 'Link Decipher, "Likely dangerous" only (score ≥ 6)', ...dangerOnly },
  { name: 'Any warning at all (score ≥ 1)', ...metrics(at(1)) },
  { name: 'Baseline: scam-heavy ending only (.top, .xyz …)', ...metrics(has('tld')) },
  { name: 'Baseline: free hosting only', ...metrics(has('free-hosting')) },
  { name: 'Baseline: brand name / look-alike only', ...metrics((r) => r.rules.some((id) => ['typosquat', 'brand-in-host', 'brand-in-path'].includes(id))) },
];

// ------------------------------------------------------------ report
const row = (cells) => '| ' + cells.join(' | ') + ' |';
const table = (head, rows) => [row(head), row(head.map(() => '---')), ...rows.map(row)].join('\n');
const showUrl = (r) => '`' + (r.label === 'benign' ? r.url : L.defang(r.url)).slice(0, 110) + '`';
const malCats = groupBy(M), benCats = groupBy(B), hardCats = groupBy(H);
const dates = [...new Set(L.readDatasets('malicious').concat(L.readDatasets('benign')).map((r) => r.file.match(/\d{4}-\d{2}-\d{2}/)?.[0]).filter(Boolean))];

const md = [];
md.push(`# Link Decipher — evaluation report`, '');
md.push(`Generated ${new Date().toISOString().slice(0, 16).replace('T', ' ')} UTC. Built-in rules only (no rule update applied). ` +
  `Headline threshold: **score ≥ ${THRESHOLD}** (${THRESHOLD >= 6 ? 'Likely dangerous' : 'Suspicious or worse'}).` +
  (DATE ? ` Data from ${DATE} only.` : dates.length ? ` Data collected on: ${dates.join(', ')}.` : ''), '');
notes.forEach((n) => md.push(`> **Note:** ${n}`, ''));

md.push('## Headline', '');
md.push(table(['', 'Links', 'Flagged', 'Not flagged'], [
  ['Malicious', M.length, headline.tp, headline.fn],
  ['Benign', B.length, headline.fp, headline.tn],
]), '');
md.push(table(['Metric', `Score ≥ ${THRESHOLD}`, 'Score ≥ 6'], [
  ['Detection rate (recall)', pct(headline.recall), pct(dangerOnly.recall)],
  ['False-alarm rate (FPR)', pct(headline.fpr), pct(dangerOnly.fpr)],
  ['Precision', pct(headline.precision), pct(dangerOnly.precision)],
]), '');
md.push(`Analysis time per link: mean **${meanUs.toFixed(0)} µs**, p95 ${p95Us.toFixed(0)} µs (Node, ${timingSample.length} links × 20).`, '');

md.push('## By category', '');
md.push(table(['Set', 'Category', 'Links', `Flagged (≥ ${THRESHOLD})`, 'Flagged (≥ 6)', 'none / caution / suspicious / danger'], [
  ...Object.entries(malCats).map(([c, rs]) => ['malicious', c, rs.length, pct(rs.filter(at(THRESHOLD)).length / rs.length), pct(rs.filter(at(6)).length / rs.length), levelsOf(rs).join(' / ')]),
  ...Object.entries(benCats).map(([c, rs]) => ['benign', c, rs.length, pct(rs.filter(at(THRESHOLD)).length / rs.length), pct(rs.filter(at(6)).length / rs.length), levelsOf(rs).join(' / ')]),
]), '');
md.push('For malicious sets "Flagged" is the detection rate; for benign sets it is the false-alarm rate.', '');

md.push('## Threshold sweep', '');
md.push(table(['Flag if score ≥', 'Detection rate', 'False-alarm rate', 'Precision', 'TP', 'FP'],
  sweep.map((s) => [s.th, pct(s.recall), pct(s.fpr), pct(s.precision), s.tp, s.fp])), '');

md.push('## Baselines', '');
md.push(table(['Method', 'Detection rate', 'False-alarm rate', 'Precision'], baselines.map((b) => [b.name, pct(b.recall), pct(b.fpr), pct(b.precision)])), '');

md.push('## Rules', '');
md.push(`How often each rule fires, how many false alarms (benign, score ≥ ${THRESHOLD}) it is part of, and how many detections it is decisive for (without it the link would drop below the threshold).`, '');
md.push(table(['Rule', 'Malicious links', 'Benign links', 'False alarms it is part of', 'Detections it decides'],
  ruleTable.map((r) => [r.id, `${r.mal} (${pct(r.mal / M.length)})`, `${r.ben} (${pct(r.ben / B.length)})`, r.fpWith, r.tpOnlyBecause])), '');

md.push('## Ablation (one rule removed at a time)', '');
md.push(table(['Rule removed', 'Detection rate', 'Δ detection', 'False-alarm rate', 'Δ false alarms'],
  ablation.filter((a) => a.dRecall || a.dFpr).map((a) => [a.id, pct(a.recall), (a.dRecall * 100).toFixed(1) + ' pts', pct(a.fpr), (a.dFpr * 100).toFixed(1) + ' pts'])), '');

md.push('## Hard cases (not in the headline)', '');
md.push(`${H.filter(at(THRESHOLD)).length} of ${H.length} caught at score ≥ ${THRESHOLD}.`, '');
md.push(table(['Technique', 'Caught', 'Missed'], Object.entries(hardCats).map(([c, rs]) => [c, rs.filter(at(THRESHOLD)).length, rs.length - rs.filter(at(THRESHOLD)).length])), '');
md.push(table(['Score', 'Technique', 'Link (defanged)', 'Rules'], H.map((r) => [r.score, r.category, showUrl(r), r.rules.join(', ') || '–'])), '');

const missed = M.filter((r) => !at(THRESHOLD)(r));
const missedWhy = Object.entries(missed.reduce((o, r) => { const k = r.rules.length ? r.rules.sort().join(' + ') : '(no warning sign)'; o[k] = (o[k] || 0) + 1; return o; }, {})).sort((a, b) => b[1] - a[1]);
md.push('## Missed malicious links', '');
md.push(`${missed.length} missed. What they had (rules below the threshold):`, '');
md.push(table(['Signs present', 'Links'], missedWhy.slice(0, 15).map(([k, n]) => [k, n])), '');
md.push('Examples (defanged):', '');
md.push(table(['Score', 'Category', 'Link'], L.sample(missed, 25).map((r) => [r.score, r.category, showUrl(r)])), '');

const fps = B.filter(at(THRESHOLD));
md.push('## False alarms', '');
md.push(`${fps.length} benign links flagged.`, '');
md.push(table(['Score', 'Category', 'Link', 'Rules'], fps.slice(0, 60).map((r) => [r.score, r.category, showUrl(r), r.rules.join(', ')])), '');

md.push('## Caveats', '');
md.push('- Malicious data comes from OpenPhish (phishing) and URLhaus (malware): public feeds with their own biases (e.g. many free-hosting pages).');
md.push('- Benign home pages (Tranco) are easy; "real-links" and "free-hosting" are the realistic benign sets.');
md.push('- Links are analyzed as text only: no unshortening and no page checks (invisible links, fake close buttons), which the extension adds in the browser.');
md.push('- Rules were written before this data was collected; keep it that way (don\'t tune rules on the test data).');

fs.mkdirSync(OUT, { recursive: true });
fs.writeFileSync(path.join(OUT, 'report.md'), md.join('\n') + '\n');
const csv = ['label,category,score,level,flagged,rules,url'].concat(M.concat(B, H).map((r) =>
  [r.label, r.category, r.score, r.level, r.score >= THRESHOLD, r.rules.join('|'), JSON.stringify(r.label === 'benign' ? r.url : L.defang(r.url))].join(',')));
fs.writeFileSync(path.join(OUT, 'results.csv'), csv.join('\n') + '\n');
fs.writeFileSync(path.join(OUT, 'summary.json'), JSON.stringify({ threshold: THRESHOLD, dates, malicious: M.length, benign: B.length, hard: H.length,
  headline, dangerOnly, sweep, baselines, rules: ruleTable, ablation, meanUs, p95Us,
  categories: { malicious: Object.fromEntries(Object.entries(malCats).map(([c, rs]) => [c, metrics(at(THRESHOLD), rs, [])])),
    benign: Object.fromEntries(Object.entries(benCats).map(([c, rs]) => [c, metrics(at(THRESHOLD), [], rs)])) } }, null, 2));

// ------------------------------------------------------------ console summary
notes.forEach((n) => console.error('Note: ' + n));
console.log(`\n=== Link Decipher — evaluation (flag if score >= ${THRESHOLD}) ===`);
console.log(`Malicious: ${M.length}  Benign: ${B.length}  Hard cases: ${H.length}${dates.length ? `  (data: ${dates.join(', ')})` : ''}`);
console.log(`Detection rate: ${pct(headline.recall)}   False-alarm rate: ${pct(headline.fpr)}   Precision: ${pct(headline.precision)}`);
console.log(`"Likely dangerous" only (>= 6): detection ${pct(dangerOnly.recall)}, false alarms ${pct(dangerOnly.fpr)}`);
for (const [c, rs] of Object.entries(malCats)) console.log(`  malicious/${c.padEnd(13)} ${String(rs.length).padStart(5)}  detected ${pct(rs.filter(at(THRESHOLD)).length / rs.length)}`);
for (const [c, rs] of Object.entries(benCats)) console.log(`  benign/${c.padEnd(16)} ${String(rs.length).padStart(5)}  false alarms ${pct(rs.filter(at(THRESHOLD)).length / rs.length)}`);
console.log(`Hard cases caught: ${H.filter(at(THRESHOLD)).length}/${H.length}`);
console.log(`Analysis time per link: mean ${meanUs.toFixed(0)} µs, p95 ${p95Us.toFixed(0)} µs`);
console.log(`\nWrote eval/results/report.md, results.csv, summary.json\n`);
