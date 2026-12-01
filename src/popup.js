const TOGGLES = { enabled: true, verboseTooltip: true, showSafe: false, resolveShortLinks: true, showTiming: false, autoUpdateRules: false };

chrome.storage.sync.get(TOGGLES, (s) => {
  for (const k of Object.keys(TOGGLES)) {
    const el = document.getElementById(k);
    el.checked = !!s[k];
    el.addEventListener('change', () => chrome.storage.sync.set({ [k]: el.checked }));
  }
});

// "Highlight links on hover" checkbox, saved as highlightMode "hover" (checked, default) or "off".
// (Older versions' "always" counts as "hover".)
chrome.storage.sync.get({ highlightMode: 'hover' }, (s) => {
  const el = document.getElementById('highlightOnHover');
  el.checked = s.highlightMode !== 'off';
  el.addEventListener('change', () => chrome.storage.sync.set({ highlightMode: el.checked ? 'hover' : 'off' }));
});

const LABELS = { none: 'Likely safe', caution: 'Caution', suspicious: 'Suspicious link', danger: 'Likely dangerous' };
const COLORS = { none: '#1e8e3e', caution: '#b06000', suspicious: '#d93025', danger: '#a50e0e' };

function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// ------------------------------------------------------------ trusted sites

let trusted = [];

function getTrusted() {
  return new Promise((done) => chrome.storage.sync.get({ trustedDomains: [] }, (s) => done(s.trustedDomains || [])));
}

function renderTrusted() {
  const ul = document.getElementById('trusted');
  if (!trusted.length) {
    ul.innerHTML = '<li class="empty">No trusted sites yet.</li>';
    return;
  }
  ul.innerHTML = trusted.map((d) =>
    `<li><span>${esc(d)}</span><button data-remove="${esc(d)}" title="Remove ${esc(d)}" aria-label="Remove ${esc(d)}">×</button></li>`).join('');
}

async function addTrusted(entry) {
  const msg = document.getElementById('trustMsg');
  const d = LinkRules.normalizeTrusted(entry);
  if (!d) { msg.textContent = 'That doesn’t look like a website address.'; return false; }
  msg.textContent = '';
  trusted = await getTrusted();
  if (!trusted.includes(d)) {
    trusted = trusted.concat(d).sort();
    await chrome.storage.sync.set({ trustedDomains: trusted });
  }
  renderTrusted();
  return true;
}

async function removeTrusted(d) {
  trusted = (await getTrusted()).filter((t) => t !== d);
  await chrome.storage.sync.set({ trustedDomains: trusted });
  renderTrusted();
  check(); // the checked link may no longer be trusted
}

document.getElementById('trustAdd').addEventListener('click', async () => {
  const input = document.getElementById('trustInput');
  if (await addTrusted(input.value)) input.value = '';
  check();
});
document.getElementById('trustInput').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') document.getElementById('trustAdd').click();
});
document.getElementById('trusted').addEventListener('click', (e) => {
  const d = e.target.getAttribute && e.target.getAttribute('data-remove');
  if (d) removeTrusted(d);
});

// ------------------------------------------------------------ manual link check

function check() {
  let v = document.getElementById('url').value.trim();
  const out = document.getElementById('out');
  if (!v) { out.innerHTML = ''; return; }
  if (!/^[a-z][a-z0-9+.-]*:/i.test(v)) v = 'https://' + v;
  const a = LinkRules.applyTrust(LinkRules.analyze(v, ''), trusted);
  const dest = LinkRules.destinationOf(a);
  const reasons = a.reasons.filter((r) => r.points > 0 || r.id === 'embedded-redirect' || r.id === 'trusted');
  out.innerHTML = `<b style="color:${COLORS[a.level]}">${LABELS[a.level]} (score ${a.score})</b>
    Goes to <b style="display:inline">${esc(dest || '?')}</b>
    ${reasons.length ? `<ul>${reasons.map((r) => `<li>${esc(r.text)}</li>`).join('')}</ul>` : ''}
    ${dest && !a.trusted && a.level !== 'none' ? `<button class="small" id="trustThis">I trust ${esc(dest)}</button>` : ''}`;
  const btn = document.getElementById('trustThis');
  if (btn) btn.addEventListener('click', async () => { await addTrusted(dest); check(); });
}

document.getElementById('check').addEventListener('click', check);
document.getElementById('url').addEventListener('keydown', (e) => { if (e.key === 'Enter') check(); });

// ------------------------------------------------------------ rule updates

function ago(ms) {
  const m = Math.round((Date.now() - ms) / 60000);
  if (m < 1) return 'just now';
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  return h < 48 ? `${h} h ago` : `${Math.round(h / 24)} days ago`;
}

function renderRuleStatus(update, status, message) {
  const el = document.getElementById('ruleStatus');
  el.className = 'status';
  let text = update
    ? `Rules version ${update.version}${update.published ? ` (published ${update.published})` : ''}: +${update.counts.brands} brands, +${update.counts.knownPhishing} reported phishing sites. Downloaded ${ago(update.fetchedAt)}.`
    : 'Using built-in rules.';
  // Which list of site endings (Public Suffix List) is in use: bundled, or from the update.
  const psl = LinkRules.suffixListInfo();
  text += psl.bundled
    ? ` Site endings: Public Suffix List of ${psl.version || 'unknown date'}${update && update.counts.suffixes ? ' (from the update)' : ' (built in)'}.`
    : ' Site endings: small built-in list (Public Suffix List not loaded).';
  if (message) {
    text = message + ' ' + text;
  } else if (status && !status.ok) {
    text = `Last check (${ago(status.checkedAt)}) failed: ${status.error} ` + text;
  }
  if ((message && /fail|could not|rejected|published yet/i.test(message)) || (!message && status && !status.ok)) el.classList.add('err');
  else if (message) el.classList.add('ok');
  el.textContent = text;
  document.getElementById('rulesReset').hidden = !update;
}

function loadRuleState() {
  return new Promise((done) => chrome.storage.local.get(['ruleUpdate', 'ruleUpdateStatus'], (s) => done(s || {})));
}

async function refreshRules(message) {
  const s = await loadRuleState();
  if (s.ruleUpdate && s.ruleUpdate.data) LinkRules.applyRuleUpdate(s.ruleUpdate.data); else LinkRules.resetRuleUpdate();
  renderRuleStatus(s.ruleUpdate, s.ruleUpdateStatus, message);
  check(); // re-check the pasted link with the current rules
}

document.getElementById('rulesCheck').addEventListener('click', () => {
  const btn = document.getElementById('rulesCheck');
  btn.disabled = true;
  btn.textContent = 'Checking…';
  chrome.runtime.sendMessage({ type: 'updateRules' }, (res) => {
    btn.disabled = false;
    btn.textContent = 'Fetch latest rules';
    if (chrome.runtime.lastError || !res) { refreshRules('Could not reach the extension background.'); return; }
    if (!res.ok) { refreshRules(res.error); return; }
    refreshRules(res.upToDate ? 'Already up to date.' : `Updated to version ${res.version}.`);
  });
});

document.getElementById('rulesReset').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'resetRules' }, () => refreshRules('Downloaded rules removed.'));
});

// Auto-update fetches in the background; show the result when it lands.
chrome.storage.onChanged.addListener((ch, area) => {
  if (area === 'local' && ('ruleUpdate' in ch || 'ruleUpdateStatus' in ch)) refreshRules();
});

getTrusted().then((t) => { trusted = t; renderTrusted(); });
refreshRules();
