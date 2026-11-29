/*
 * Inspect Hidden Links — content script.
 *
 * Runs in Chrome's isolated world: it never executes page scripts and never
 * fetches anything itself. It reads the link's href/text, runs the local
 * rules engine, and shows a tooltip. Only shortened links are sent to the
 * background worker for safe redirect resolution.
 */
(() => {
  'use strict';
  if (window.__inspectHiddenLinks) return;
  window.__inspectHiddenLinks = true;

  const HOVER_DELAY_MS = 250;
  const settings = { showSafe: false, resolveShortLinks: true, showTiming: false, enabled: true };
  chrome.storage.sync.get(settings, (s) => Object.assign(settings, s));
  chrome.storage.onChanged.addListener((ch) => {
    for (const k in ch) settings[k] = ch[k].newValue;
  });

  const cache = new Map(); // href|text -> analysis
  let hoverTimer = null;
  let currentLink = null;

  // ------------------------------------------------------------ tooltip (shadow DOM so page CSS can't touch it)
  const hostEl = document.createElement('div');
  hostEl.style.cssText = 'all: initial; position: fixed; top: 0; left: 0; z-index: 2147483647; pointer-events: none;';
  const shadow = hostEl.attachShadow({ mode: 'closed' });
  shadow.innerHTML = `
    <style>
      .tip { position: fixed; max-width: 380px; min-width: 240px; font: 13px/1.4 system-ui, -apple-system, "Segoe UI", sans-serif;
             color: #1a1a1a; background: #fff; border-radius: 10px; box-shadow: 0 6px 24px rgba(0,0,0,.22);
             border-left: 6px solid var(--c); overflow: hidden; display: none; }
      .tip.show { display: block; }
      .hd { padding: 8px 12px 6px; background: var(--bg); display: flex; align-items: center; gap: 8px; }
      .badge { font-weight: 700; font-size: 12px; letter-spacing: .02em; text-transform: uppercase; color: var(--c); }
      .dest { padding: 6px 12px 2px; }
      .dest .lbl { color: #666; font-size: 11px; text-transform: uppercase; letter-spacing: .04em; }
      .dest .dom { font-size: 16px; font-weight: 700; word-break: break-all; }
      .full { color: #555; font-size: 11px; word-break: break-all; padding: 0 12px 6px; max-height: 3.2em; overflow: hidden; }
      ul { margin: 0; padding: 4px 12px 8px 28px; }
      li { margin: 3px 0; }
      .chain { padding: 2px 12px 8px; font-size: 11px; color: #444; }
      .chain ol { margin: 2px 0 0; padding-left: 18px; }
      .chain li { word-break: break-all; }
      .ft { padding: 4px 12px 6px; font-size: 10px; color: #888; border-top: 1px solid #eee; }
    </style>
    <div class="tip" role="tooltip" aria-live="polite"></div>`;
  const tip = shadow.querySelector('.tip');
  (document.body || document.documentElement).appendChild(hostEl);

  const LEVELS = {
    none:       { label: 'No warning signs',  c: '#1e8e3e', bg: '#e6f4ea' },
    caution:    { label: 'Caution',           c: '#b06000', bg: '#fef7e0' },
    suspicious: { label: 'Suspicious link',   c: '#d93025', bg: '#fce8e6' },
    danger:     { label: 'Likely dangerous',  c: '#a50e0e', bg: '#f9d6d3' },
  };

  function esc(s) {
    return String(s).replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
  }

  function render(a, extra) {
    const lv = LEVELS[a.level] || LEVELS.none;
    tip.style.setProperty('--c', lv.c);
    tip.style.setProperty('--bg', lv.bg);
    const destDomain = a.resolvedDomain || (a.embeddedTarget ? a.embeddedTarget.domain : a.domain) || a.url.split(':')[0] + ':';
    const reasons = a.reasons.filter((r) => r.points > 0 || r.id === 'embedded-redirect' || r.id === 'shortener');
    let html = `<div class="hd"><span class="badge">${esc(lv.label)}</span></div>
      <div class="dest"><div class="lbl">Actually goes to</div><div class="dom">${esc(destDomain)}</div></div>
      <div class="full">${esc(a.resolvedUrl || a.url)}</div>`;
    if (reasons.length) html += `<ul>${reasons.slice(0, 5).map((r) => `<li>${esc(r.text)}</li>`).join('')}</ul>`;
    if (extra) html += extra;
    if (settings.showTiming) {
      html += `<div class="ft">Analyzed in ${a.ms.toFixed(2)} ms · score ${a.score}${a.resolveMs != null ? ` · resolved in ${a.resolveMs} ms` : ''}</div>`;
    }
    tip.innerHTML = html;
  }

  function position(link) {
    const r = link.getBoundingClientRect();
    tip.classList.add('show');
    const tw = tip.offsetWidth, th = tip.offsetHeight;
    let top = r.bottom + 8;
    if (top + th > window.innerHeight - 8) top = Math.max(8, r.top - th - 8);
    let left = Math.min(Math.max(8, r.left), window.innerWidth - tw - 8);
    tip.style.top = top + 'px';
    tip.style.left = left + 'px';
  }

  function hide() {
    tip.classList.remove('show');
    currentLink = null;
  }

  // ------------------------------------------------------------ DOM-level checks (overlays, invisible links)
  function domReasons(link) {
    const out = [];
    let opacity = 1;
    for (let el = link; el && el.nodeType === 1; el = el.parentElement) {
      const cs = getComputedStyle(el);
      opacity *= parseFloat(cs.opacity || '1');
      if (opacity < 0.1) break;
    }
    if (opacity < 0.1) {
      out.push({ id: 'invisible-link', points: 5, text: 'This link is invisible and placed over the page — you may click it without knowing.' });
    }
    const r = link.getBoundingClientRect();
    const area = r.width * r.height;
    const vp = window.innerWidth * window.innerHeight;
    if (vp > 0 && area / vp > 0.4) {
      out.push({ id: 'huge-link', points: 2, text: 'This link covers most of the page, so clicking almost anywhere opens it.' });
    }
    return out;
  }

  function linkText(link) {
    const t = (link.innerText || link.textContent || '').trim();
    return t || link.getAttribute('title') || link.getAttribute('aria-label') || '';
  }

  function analyzeLink(link) {
    const href = link.href; // fully-resolved absolute URL
    const text = linkText(link).slice(0, 300);
    const key = href + '\u0000' + text;
    let a = cache.get(key);
    if (!a) {
      a = LinkRules.analyze(href, text);
      cache.set(key, a);
      if (cache.size > 2000) cache.delete(cache.keys().next().value);
    }
    // DOM checks depend on layout, so compute fresh each time
    const extra = domReasons(link);
    if (extra.length) {
      const reasons = extra.concat(a.reasons);
      const score = reasons.reduce((s, r) => s + r.points, 0);
      a = { ...a, reasons, score, level: LinkRules.levelFor(score) };
    }
    return a;
  }

  function chainHtml(res) {
    if (!res) return '';
    if (res.disabled) return '<div class="chain">Short-link resolving is turned off.</div>';
    if (res.blocked) return `<div class="chain">⚠ ${esc(res.blocked)}</div>`;
    if (res.error) return `<div class="chain">Could not resolve this short link (${esc(res.error)}).</div>`;
    if (!res.chain || res.chain.length < 2) return '<div class="chain">Short link did not redirect.</div>';
    const items = res.chain.map((u) => `<li>${esc(LinkRules.registrableDomain(new URL(u).hostname))}</li>`).join('');
    return `<div class="chain">Redirect path${res.truncated ? ' (stopped after limit)' : ''}:<ol>${items}</ol></div>`;
  }

  function show(link) {
    if (!settings.enabled) return;
    if (!link.href || /^(mailto|tel|sms):/i.test(link.href)) return;
    const a = analyzeLink(link);
    if (a.skipped) return;
    currentLink = link;

    const needsResolve = a.isShortener && settings.resolveShortLinks;
    if (a.level === 'none' && !needsResolve && !settings.showSafe) { hide(); return; }

    render(a, needsResolve ? '<div class="chain">Checking where this short link leads…</div>' : '');
    position(link);

    if (needsResolve) {
      chrome.runtime.sendMessage({ type: 'resolve', url: a.url }, (res) => {
        if (chrome.runtime.lastError || currentLink !== link) return;
        if (res && res.finalUrl && res.finalUrl !== a.url && !res.blocked) {
          const fin = LinkRules.analyze(res.finalUrl, linkText(link));
          const reasons = a.reasons.concat(fin.reasons.map((r) => ({ ...r, id: 'res:' + r.id, text: 'Final destination: ' + r.text })));
          const score = reasons.reduce((s, r) => s + r.points, 0);
          const merged = { ...a, reasons, score, level: LinkRules.levelFor(score),
            resolvedUrl: res.finalUrl, resolvedDomain: LinkRules.registrableDomain(new URL(res.finalUrl).hostname), resolveMs: res.ms };
          render(merged, chainHtml(res));
        } else {
          const blocked = res && res.blocked ? { ...a, score: a.score + 4, level: LinkRules.levelFor(a.score + 4) } : a;
          render(blocked, chainHtml(res));
        }
        position(link);
      });
    }
  }

  // ------------------------------------------------------------ events (delegated: zero per-link cost on big pages)
  function linkFrom(target) {
    return target && target.closest ? target.closest('a[href], area[href]') : null;
  }

  document.addEventListener('mouseover', (e) => {
    const link = linkFrom(e.target);
    if (!link || link === currentLink) return;
    clearTimeout(hoverTimer);
    hoverTimer = setTimeout(() => show(link), HOVER_DELAY_MS);
  }, true);

  document.addEventListener('mouseout', (e) => {
    const link = linkFrom(e.target);
    if (!link) return;
    if (e.relatedTarget && link.contains(e.relatedTarget)) return;
    clearTimeout(hoverTimer);
    if (link === currentLink) hide();
  }, true);

  // Keyboard users: show on focus
  document.addEventListener('focusin', (e) => {
    const link = linkFrom(e.target);
    if (link) show(link);
  }, true);
  document.addEventListener('focusout', (e) => {
    if (linkFrom(e.target) === currentLink) hide();
  }, true);

  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') hide(); }, true);
  window.addEventListener('scroll', () => { if (currentLink) hide(); }, { passive: true, capture: true });
})();
