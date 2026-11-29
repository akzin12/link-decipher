const DEFAULTS = { enabled: true, showSafe: false, resolveShortLinks: true, showTiming: false };

chrome.storage.sync.get(DEFAULTS, (s) => {
  for (const k of Object.keys(DEFAULTS)) {
    const el = document.getElementById(k);
    el.checked = !!s[k];
    el.addEventListener('change', () => chrome.storage.sync.set({ [k]: el.checked }));
  }
});

const LABELS = { none: 'No warning signs', caution: 'Caution', suspicious: 'Suspicious link', danger: 'Likely dangerous' };
const COLORS = { none: '#1e8e3e', caution: '#b06000', suspicious: '#d93025', danger: '#a50e0e' };

function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function check() {
  let v = document.getElementById('url').value.trim();
  if (!v) return;
  if (!/^[a-z][a-z0-9+.-]*:/i.test(v)) v = 'https://' + v;
  const a = LinkRules.analyze(v, '');
  const out = document.getElementById('out');
  const dest = a.embeddedTarget ? a.embeddedTarget.domain : a.domain;
  const reasons = a.reasons.filter((r) => r.points > 0 || r.id === 'embedded-redirect');
  out.innerHTML = `<b style="color:${COLORS[a.level]}">${LABELS[a.level]} (score ${a.score})</b>
    Goes to <b style="display:inline">${esc(dest || '?')}</b>
    ${reasons.length ? `<ul>${reasons.map((r) => `<li>${esc(r.text)}</li>`).join('')}</ul>` : ''}`;
}

document.getElementById('check').addEventListener('click', check);
document.getElementById('url').addEventListener('keydown', (e) => { if (e.key === 'Enter') check(); });
