/*
 * Shared helpers for the evaluation scripts.
 *
 * Datasets live in eval/data/ as tab-separated files, one link per line:
 *   <category>\t<url>
 * e.g. "openphish\thxxps://login-example[.]top/verify". Lines starting with "#" are comments.
 *
 * Malicious links are stored DEFANGED (hxxp://, [.] in the host) so that antivirus /
 * macOS malware scanners don't treat the files as malicious, and so nobody can open
 * one by accident. They are converted back ("refanged") only in memory for analysis.
 */
const fs = require('fs');
const path = require('path');
const R = require('../src/rules.js');

const DATA_DIR = path.join(__dirname, 'data');
const UA = 'LinkDecipher-eval/1.0 (research; link analysis only)';

/** hxxps://evil[.]com/x  <->  https://evil.com/x */
function defang(url) {
  const m = url.match(/^(https?)(:\/\/)([^/?#]*)(.*)$/i);
  if (!m) return url.replace(/^http/i, 'hxxp');
  return m[1].replace(/^http/i, 'hxxp') + m[2] + m[3].replace(/\./g, '[.]') + m[4];
}
function refang(url) {
  return url.replace(/^hxxp/i, 'http').replace(/\[\.\]/g, '.');
}

/** Read every "<prefix>-*.tsv" file in eval/data -> [{ category, url, file }] (refanged). */
function readDatasets(prefix) {
  if (!fs.existsSync(DATA_DIR)) return [];
  const files = fs.readdirSync(DATA_DIR).filter((f) => f.startsWith(prefix + '-') && f.endsWith('.tsv')).sort();
  const out = [];
  for (const f of files) {
    for (const line of fs.readFileSync(path.join(DATA_DIR, f), 'utf8').split(/\r?\n/)) {
      if (!line.trim() || line.startsWith('#')) continue;
      const [category, raw] = line.split('\t');
      if (!raw) continue;
      out.push({ category: category.trim(), url: refang(raw.trim()), file: f });
    }
  }
  return out;
}

/** Write a dataset file. Malicious datasets are defanged. */
function writeDataset(file, header, rows, { defangUrls }) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const lines = header.map((h) => '# ' + h).concat(rows.map((r) => `${r.category}\t${defangUrls ? defang(r.url) : r.url}`));
  fs.writeFileSync(path.join(DATA_DIR, file), lines.join('\n') + '\n');
  return path.join('eval', 'data', file);
}

/** Site of a URL (registrable domain), or '' if it can't be parsed. */
function siteOf(url) {
  try { return R.registrableDomain(new URL(url).hostname); } catch (e) { return ''; }
}

/** Keep at most `perSite` links per site, so one phishing kit doesn't dominate. */
function capPerSite(urls, perSite) {
  const seen = new Map();
  return urls.filter((u) => {
    const s = siteOf(u);
    if (!s) return false;
    const n = (seen.get(s) || 0) + 1;
    seen.set(s, n);
    return n <= perSite;
  });
}

/** Random sample of n items (Fisher–Yates on a copy). */
function sample(items, n) {
  const a = items.slice();
  for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; }
  return a.slice(0, n);
}

function isHttpUrl(s) {
  try { const u = new URL(s); return u.protocol === 'http:' || u.protocol === 'https:'; } catch (e) { return false; }
}

/** Read KEY=value from eval/.env without printing it. */
function readEnvKey(name) {
  if (process.env[name]) return process.env[name].trim();
  const p = path.join(__dirname, '.env');
  if (!fs.existsSync(p)) return '';
  const line = fs.readFileSync(p, 'utf8').split(/\r?\n/).reverse().find((l) => l.startsWith(name + '='));
  return line ? line.slice(name.length + 1).trim().replace(/^["']|["']$/g, '') : '';
}

async function fetchText(url, opts = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), opts.timeoutMs || 20000);
  try {
    const res = await fetch(url, { headers: { 'User-Agent': UA, ...(opts.headers || {}) }, redirect: 'follow', signal: ctrl.signal });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.text();
  } finally {
    clearTimeout(timer);
  }
}

const today = () => new Date().toISOString().slice(0, 10);

module.exports = { DATA_DIR, defang, refang, readDatasets, writeDataset, siteOf, capPerSite, sample, isHttpUrl, readEnvKey, fetchText, today };
