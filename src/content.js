/*
 * Link Decipher — content script.
 *
 * Runs in Chrome's isolated world: it never executes page scripts and never
 * fetches anything itself. It reads the link's href/text, runs the local
 * rules engine, and shows a tooltip. Only shortened links are sent to the
 * background worker for safe redirect resolution.
 */
(() => {
  'use strict';
  if (window.__linkDecipher) return;
  window.__linkDecipher = true;

  const HOVER_DELAY_MS = 250;
  // highlightMode: 'hover' = outline the link under the pointer (default), 'off' = no outlines.
  // (Older versions had "always", which now counts as 'hover'.)
  const settings = { showSafe: false, resolveShortLinks: true, showTiming: false, enabled: true, highlightMode: 'hover', verboseTooltip: true, trustedDomains: [] };
  const highlightMode = () => (settings.highlightMode === 'off' ? 'off' : 'hover');
  // Nothing is shown until the saved settings have loaded, so the first hover
  // on a page can't use the defaults instead of the user's choices.
  const settingsLoaded = new Promise((done) => chrome.storage.sync.get(settings, (s) => { Object.assign(settings, s); done(); }));
  // Downloaded rule updates (popup → "Rule updates") are data lists stored locally.
  function useRuleUpdate(u) {
    if (u && u.data) LinkRules.applyRuleUpdate(u.data); else LinkRules.resetRuleUpdate();
  }
  const rulesLoaded = new Promise((done) => chrome.storage.local.get('ruleUpdate', (s) => { useRuleUpdate(s && s.ruleUpdate); done(); }));
  const settingsReady = Promise.all([settingsLoaded, rulesLoaded]);
  chrome.storage.onChanged.addListener((ch, area) => {
    if (area === 'local' && 'ruleUpdate' in ch) {
      useRuleUpdate(ch.ruleUpdate.newValue);
      cache.clear();
      refreshHighlights();
      return;
    }
    if (area !== 'sync') return;
    for (const k in ch) settings[k] = ch[k].newValue;
    if ('highlightMode' in ch || 'trustedDomains' in ch || 'enabled' in ch) refreshHighlights();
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
      /* Dark style: black box with a double white border, rounded corners and a soft drop shadow. Colour only for the
         warning: the level label (white on the level colour), the RISK meter and the ▶ markers.
         --c: level colour (label background); --cl: brighter version for coloured text on black.
         Two layouts (popup -> "Detailed tooltip"):
           detailed: level + RISK, "Actually goes to" + destination, address, reasons, redirect path;
           label:    one line, "⚠ Likely dangerous  paypa1.com  RISK ■■■■■■". */
      .tip { position: fixed; box-sizing: border-box; max-width: min(380px, calc(100vw - 16px)); min-width: min(240px, calc(100vw - 16px));
             font: 13px/1.4 system-ui, -apple-system, "Segoe UI", sans-serif; color: #f2f2f2; background: #000;
             border: 3px solid #fff; outline: 3px solid #000; border-radius: 10px; box-shadow: 0 6px 24px rgba(0,0,0,.22), 0 0 0 1px rgba(0,0,0,.08);
             overflow: hidden; display: none; }
      .tip.show { display: block; }
      .hd { padding: 7px 10px 6px; background: #000; border-bottom: 3px solid #fff; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
      .badge { font-weight: 800; font-size: 12.5px; color: #fff; background: var(--c); padding: 2px 8px 3px; border-radius: 4px; white-space: nowrap; }
      .meter { margin-left: auto; display: inline-flex; align-items: center; gap: 2px; font-size: 9.5px; font-weight: 800; letter-spacing: .08em; color: #a8a8a8; }
      .meter b { margin-right: 5px; }
      .meter i { display: inline-block; width: 7px; height: 10px; background: #333; }
      .meter i.on { background: var(--cl); }
      .dest { padding: 8px 10px 0; }
      .dest .lbl { color: #9a9a9a; font-size: 10.5px; text-transform: uppercase; letter-spacing: .08em; }
      .dest .dom { color: #fff; font-size: 16px; font-weight: 800; word-break: break-all; }
      .dest .note { color: var(--cl); font-size: 11px; font-weight: 700; }
      .full { color: #9a9a9a; font: 11px/1.4 ui-monospace, Menlo, Consolas, monospace; word-break: break-all; padding: 2px 10px 6px; max-height: 3em; overflow: hidden; }
      ul { margin: 0; padding: 2px 10px 8px 26px; list-style: none; }
      ul > li { position: relative; margin: 3px 0; }
      ul > li::before { content: "▶"; position: absolute; left: -15px; top: 2px; font-size: 9px; color: var(--cl); }
      .chain { padding: 0 10px 8px; font-size: 11px; color: #bdbdbd; }
      .chain ol { margin: 2px 0 0; padding-left: 18px; }
      .chain li { word-break: break-all; }
      .chain .warn { color: var(--cl); font-weight: 700; }
      .ft { padding: 4px 10px 6px; font-size: 10px; color: #8a8a8a; border-top: 2px dashed #333; }
      /* Label only: one line. */
      .tip.label { min-width: 0; }
      .tip.label .hd { padding: 6px 8px; border-bottom: 0; }
      .tip.label .dom { color: #fff; font-weight: 700; }
      .tip.label .ft { padding: 3px 8px 5px; }
      /* Expanded details (from the small-frame badge): the whole address. */
      .tip.expanded .full { max-height: none; }
      /* Small frames (ads): only a badge; clicking it opens the details over the whole frame. */
      .tip.compact { min-width: 0; pointer-events: auto; cursor: pointer; }
      .tip.compact .hd { padding: 4px 6px; border-bottom: 0; gap: 3px 8px; }
      .tip.compact:hover .hint { text-decoration: underline; }
      .hint { font-size: 10px; color: #c8c8c8; }
      .tip.expanded { pointer-events: auto; overflow-y: auto; max-width: none; min-width: 0; }
      .close { display: block; margin: 2px 10px 8px auto; padding: 3px 12px; font: 700 12px system-ui, sans-serif;
               border: 2px solid #fff; border-radius: 6px; background: #fff; color: #000; cursor: pointer; }
      .close:hover { background: #000; color: #fff; }
    </style>
    <div class="tip" role="tooltip" aria-live="polite"></div>`;
  const tip = shadow.querySelector('.tip');

  // Single-page apps can replace <body> and delete the tooltip host; put it back when needed.
  // Attached to <html>, not <body>: a transform/filter on <body> would make
  // "position: fixed" relative to the body and push the tooltip off-screen.
  function ensureHost() {
    if (!hostEl.isConnected) document.documentElement.appendChild(hostEl);
  }
  ensureHost();

  // c: level colour (label background, link outline); cl: brighter version for coloured text on black.
  const LEVELS = {
    none:       { label: 'Likely safe',       c: '#1e8e3e', cl: '#4cd17a', bg: '#e6f4ea' },
    realClose:  { label: 'Real close button', c: '#1e8e3e', cl: '#4cd17a', bg: '#e6f4ea' },
    caution:    { label: 'Caution',           c: '#b06000', cl: '#f5a623', bg: '#fef7e0' },
    suspicious: { label: 'Suspicious',        c: '#d93025', cl: '#ff6a5c', bg: '#fce8e6' },
    danger:     { label: 'Likely dangerous',  c: '#a50e0e', cl: '#ff4d42', bg: '#f9d6d3' },
  };

  function esc(s) {
    return String(s).replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
  }

  let lastRender = null; // { a, chain } of the tooltip on screen, to switch between badge and details
  let tipMode = 'full';  // 'full' | 'compact' (badge only) | 'expanded' (details filling the frame)

  function levelOf(a) {
    return a.realClose ? LEVELS.realClose : (LEVELS[a.level] || LEVELS.none);
  }

  // Notes without points that still explain the result.
  const INFO_IDS = ['embedded-redirect', 'shortener', 'trusted', 'real-close', 'same-site'];

  /** Long names are cut in the middle so both ends stay visible: "account-verifica…update.com". */
  function middleCut(s, max = 34) {
    return s.length > max ? s.slice(0, Math.ceil(max / 2) - 1) + '…' + s.slice(-Math.floor(max / 2)) : s;
  }

  /** Where the link goes: { name, note }. note is set when a short link wasn't followed to the end. */
  function destinationOf(a) {
    if (a.realClose) return { name: 'Stays on this page', note: '' };
    const name = LinkRules.destinationOf(a) || (/^javascript:/i.test(a.url) ? 'Runs code on this page' : a.url.split(':')[0] + ':');
    if (!a.unknownDest) return { name, note: '' };
    // Hop limit / timeout: the last site reached, marked as not final.
    if (!a.resolvedDomain) return { name: 'Unknown', note: 'not followed' };
    return { name: a.resolvedDomain, note: `last site reached after ${a.hops} hop${a.hops === 1 ? '' : 's'}, may go further` };
  }

  /**
   * The tooltip. `chain` is the short-link result ({ checking } while it's being followed).
   * Detailed (default, or the expanded small-frame details): level, "Actually goes to" +
   * destination, address, reasons, redirect path. Otherwise one line: level + destination.
   */
  function render(a, chain) {
    lastRender = { a, chain };
    const lv = levelOf(a);
    const expanded = tipMode === 'expanded';
    const detailed = expanded || settings.verboseTooltip !== false;
    tip.style.setProperty('--c', lv.c);
    tip.style.setProperty('--cl', lv.cl);
    tip.style.setProperty('--bg', lv.bg);
    tip.classList.toggle('expanded', expanded);
    tip.classList.toggle('label', !detailed);
    tip.classList.remove('compact');

    let html;
    if (!detailed) {
      const safe = lv === LEVELS.none || lv === LEVELS.realClose;
      // Short links show where they start and where they end: "bit.ly → parcel-check.pages.dev".
      const from = a.isShortener ? `${siteOf(a.url)} → ` : '';
      const d = destinationOf(a);
      const dest = chain && chain.checking ? `${siteOf(a.url)} → …` : from + middleCut(d.name) + (a.unknownDest && a.hops ? ` (${a.hops}+ hops)` : '');
      html = `<div class="hd"><span class="badge">${safe ? '✓' : '⚠'} ${esc(lv.label)}</span><span class="dom">${esc(dest)}</span>${meterHtml(a)}</div>`;
    } else {
      const reasons = a.reasons.filter((r) => r.points > 0 || INFO_IDS.includes(r.id));
      html = `<div class="hd"><span class="badge">${esc(lv.label)}</span>${meterHtml(a)}</div>
        <div class="dest"><div class="lbl">Actually goes to</div><div class="dom">${esc(destinationOf(a).name)}</div>${destinationOf(a).note ? `<div class="note">${esc(destinationOf(a).note)}</div>` : ''}</div>
        <div class="full">${esc(a.resolvedUrl || a.url)}</div>`;
      if (reasons.length) html += `<ul>${reasons.slice(0, expanded ? reasons.length : 5).map((r) => `<li>${esc(r.text)}</li>`).join('')}</ul>`;
      html += chainHtml(chain, a.url);
    }
    if (settings.showTiming) {
      const ms = typeof a.ms === 'number' ? a.ms.toFixed(2) : '–'; // never crash on a missing timing
      html += `<div class="ft">Analyzed in ${ms} ms · score ${a.score}${a.resolveMs != null ? ` · resolved in ${a.resolveMs} ms` : ''}</div>`;
    }
    if (expanded) html += '<button class="close" type="button">Close</button>';
    tip.innerHTML = html;
  }

  /**
   * RISK meter, game style: 6 blocks, one per point of the score (6+ = full, "Likely dangerous").
   * Trusted links, links back to the same site and real close buttons show an empty meter.
   */
  const METER_BLOCKS = 6;
  function meterHtml(a) {
    const n = a.trusted || a.sameSite || a.realClose ? 0 : Math.max(0, Math.min(METER_BLOCKS, Math.round(a.score || 0)));
    const blocks = Array.from({ length: METER_BLOCKS }, (_, i) => `<i${i < n ? ' class="on"' : ''}></i>`).join('');
    return `<span class="meter" role="img" aria-label="Risk ${n} of ${METER_BLOCKS}"><b>RISK</b>${blocks}</span>`;
  }

  /** Badge only: the level and how to see the details. Used when the full tooltip can't fit. */
  function renderCompact() {
    const lv = levelOf(lastRender.a);
    tip.classList.add('compact');
    tip.classList.remove('expanded');
    tip.innerHTML = `<div class="hd"><span class="badge">${lv === LEVELS.none || lv === LEVELS.realClose ? '✓' : '⚠'} ${esc(lv.label)}</span>` +
      '<span class="hint">Click for details</span></div>';
  }

  let lastPointer = null; // where the mouse is, to pick the right line of a link that wraps

  /** The part of the link to place the tooltip next to (the line under the mouse for wrapped links). */
  function anchorRect(link) {
    const rects = [...link.getClientRects()].filter((r) => r.width || r.height);
    if (lastPointer && rects.length > 1) {
      const hit = rects.find((r) => lastPointer.x >= r.left && lastPointer.x <= r.right && lastPointer.y >= r.top && lastPointer.y <= r.bottom);
      if (hit) return hit;
    }
    return rects[0] || link.getBoundingClientRect();
  }

  const M = 8, GAP = 8; // margin from the screen edge, gap from the link

  /**
   * The area actually visible on screen. visualViewport excludes scrollbars and the
   * on-screen keyboard, follows pinch-zoom, and gives the frame's own size inside an iframe.
   */
  function viewport() {
    const vv = window.visualViewport;
    return vv ? { w: vv.width, h: vv.height, x: vv.offsetLeft, y: vv.offsetTop }
      : { w: window.innerWidth, h: window.innerHeight, x: 0, y: 0 };
  }

  /**
   * Below the link, or above it when there isn't room below. If it fits on neither
   * side, use the side with more room and cap its height, so it is never cut off.
   * r is relative to the visible area; v.x/v.y convert back for position: fixed.
   */
  function place(r, v) {
    const spaceBelow = v.h - r.bottom - GAP - M;
    const spaceAbove = r.top - GAP - M;
    let th = tip.offsetHeight;
    let top;
    if (th <= spaceBelow) {
      top = r.bottom + GAP;
    } else if (th <= spaceAbove) {
      top = r.top - GAP - th;
    } else {
      const below = spaceBelow >= spaceAbove;
      tip.style.maxHeight = Math.max(below ? spaceBelow : spaceAbove, 24) + 'px';
      th = tip.offsetHeight;
      top = below ? r.bottom + GAP : r.top - GAP - th;
    }
    // Final clamp: also covers links that are partly off-screen.
    top = Math.min(Math.max(M, top), Math.max(M, v.h - M - th));
    const left = Math.min(Math.max(M, r.left), Math.max(M, v.w - tip.offsetWidth - M));
    tip.style.top = (top + v.y) + 'px';
    tip.style.left = (left + v.x) + 'px';
  }

  function position(link) {
    ensureHost();
    tip.classList.add('show');
    tip.style.maxHeight = '';
    tip.style.width = '';
    const v = viewport();
    if (tipMode === 'expanded') { // details fill the frame / screen, scrollable
      tip.style.width = (v.w - 2 * M) + 'px';
      tip.style.maxHeight = (v.h - 2 * M) + 'px';
      tip.style.top = (v.y + M) + 'px';
      tip.style.left = (v.x + M) + 'px';
      return;
    }
    const a = anchorRect(link);
    const r = { top: a.top - v.y, bottom: a.bottom - v.y, left: a.left - v.x };
    // The full tooltip was just rendered: can it be shown completely, below or above
    // the link? If not (typically inside a small ad frame), show only the badge.
    const th = tip.offsetHeight;
    const fits = tip.offsetWidth + 2 * M <= v.w &&
      (th <= v.h - r.bottom - GAP - M || th <= r.top - GAP - M);
    tipMode = fits ? 'full' : 'compact';
    if (!fits) renderCompact();
    place(r, v);
  }

  function rerender() {
    if (!currentLink || !lastRender) return;
    render(lastRender.a, lastRender.chain);
    position(currentLink);
  }
  window.addEventListener('resize', rerender, { passive: true });
  if (window.visualViewport) window.visualViewport.addEventListener('resize', rerender, { passive: true });

  function hide() {
    tip.classList.remove('show', 'compact', 'expanded');
    if (currentLink) unmark(currentLink);
    tipMode = 'full';
    currentLink = null;
  }

  // ---- badge (small frames): click for details. It disappears as soon as the cursor is
  // anywhere other than the link, the badge, or the narrow strip of gap directly between
  // them (the path from the link to the badge). Chrome doesn't always send mouseenter/
  // mouseleave (e.g. when the badge appears under a still cursor, or the cursor leaves an
  // iframe), so the cursor position is checked on the mouse events themselves.
  const SLACK = 2; // px of tolerance around the boxes

  function inBox(x, y, r) {
    return r.right >= r.left && r.bottom >= r.top &&
      x >= r.left - SLACK && x <= r.right + SLACK && y >= r.top - SLACK && y <= r.bottom + SLACK;
  }

  /** Is the point over the link, the badge, or the gap strip between them? */
  function overLinkOrBadge(x, y) {
    if (!currentLink) return false;
    const links = [...currentLink.getClientRects()].filter((r) => r.width || r.height);
    const b = tip.getBoundingClientRect();
    if (links.some((r) => inBox(x, y, r)) || inBox(x, y, b)) return true;
    // Strip between the link and the badge: where they overlap horizontally, between
    // the nearer edges vertically (the badge is placed straight below or above the link).
    return links.some((r) => inBox(x, y, {
      left: Math.max(r.left, b.left), right: Math.min(r.right, b.right),
      top: Math.min(r.bottom, b.bottom), bottom: Math.max(r.top, b.top),
    }));
  }

  /** Leaving the badge area: hide unless the cursor is still on the link / badge / gap. */
  function checkPointer(x, y) {
    if (tipMode === 'compact' && currentLink && !overLinkOrBadge(x, y)) hide();
  }

  document.addEventListener('mousemove', (e) => checkPointer(e.clientX, e.clientY), { capture: true, passive: true });
  // The cursor left this frame / window entirely: no more mouse moves will arrive here.
  document.documentElement.addEventListener('mouseleave', () => { if (tipMode === 'compact') hide(); });

  tip.addEventListener('mouseleave', (e) => {
    if (tipMode !== 'compact') return;
    if (currentLink && e.relatedTarget && currentLink.contains(e.relatedTarget)) return; // back onto the link
    checkPointer(e.clientX, e.clientY);
  });
  tip.addEventListener('click', (e) => {
    // Keep the click away from the page (e.g. so an ad doesn't count it).
    e.stopPropagation();
    e.preventDefault();
    if (tipMode === 'compact') {
      tipMode = 'expanded';
      rerender();
    } else if (tipMode === 'expanded' && e.target.closest && e.target.closest('.close')) {
      hide();
    }
  });

  // ------------------------------------------------------------ DOM-level checks (overlays, invisible links)
  function domReasons(link, a) {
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
    const fake = fakeCloseReason(link, a);
    if (fake) out.push(fake);
    return out;
  }

  // ------------------------------------------------------------ fake "close" / "skip ad" buttons
  // A real close button stays on the page (javascript:void(0), "#", or a same-site link).
  // A fake one looks like "×" / "Close" / "Skip ad" but opens another website.
  const CLOSE_TEXT = /^(?:[×✕✖✗╳xX]|close|close ad|close this ad|skip|skip ad|skip this ad|dismiss|no,? thanks|cancel|exit)$/i;
  const CLOSE_LABEL = /\b(close|dismiss|skip ad)\b/i;
  const CLOSE_CLASS = /(^|[-_\s])close|close([-_\s]|btn|button|$)/i;
  const NAVIGATING_CODE = /window\.open|location(\.href)?\s*=|location\.(assign|replace)|\.click\(\)/i;

  function looksLikeClose(link) {
    const text = (link.textContent || '').replace(/\s+/g, ' ').trim().replace(/[.!]$/, '');
    if (text && CLOSE_TEXT.test(text)) return true;
    if (!text || text.length <= 2) {
      const label = (link.getAttribute('aria-label') || '') + ' ' + (link.getAttribute('title') || '');
      if (CLOSE_LABEL.test(label)) return true;
      const cls = (typeof link.className === 'string' ? link.className : '') + ' ' + (link.id || '');
      if (CLOSE_CLASS.test(cls)) return true;
    }
    return false;
  }

  /**
   * A close button we can see stays on the page: its link only runs page code
   * (javascript:void(0)) or jumps within the page ("#"), and its inline onclick
   * doesn't open another page. Click handlers added by page scripts can't be
   * seen, so this means "doesn't link anywhere", not a guarantee.
   */
  function isRealClose(link, a) {
    if (!looksLikeClose(link) || fakeCloseReason(link, a)) return false;
    const staysOnPage = /^javascript:/i.test(link.href)
      ? !a.embeddedTarget
      : /^https?:/i.test(link.href) && link.href.split('#')[0] === location.href.split('#')[0];
    return staysOnPage && !NAVIGATING_CODE.test(link.getAttribute('onclick') || '');
  }

  function fakeCloseReason(link, a) {
    if (!looksLikeClose(link)) return null;
    const pageDomain = LinkRules.registrableDomain(location.hostname);
    // 1. The link itself (or its javascript: code) goes to another site
    const dest = LinkRules.destinationOf(a);
    const navigates = /^https?:/i.test(link.href) ? link.href.split('#')[0] !== location.href.split('#')[0] : !!a.embeddedTarget;
    if (navigates && dest && dest !== pageDomain) {
      return { id: 'fake-close', points: 6, text: `This looks like a close button, but clicking it opens ${dest}.` };
    }
    // 2. The href does nothing, but the inline click code opens another page.
    //    (Handlers added from page scripts can't be seen without running page code.)
    const onclick = link.getAttribute('onclick') || '';
    if (NAVIGATING_CODE.test(onclick)) {
      const m = onclick.match(/https?:\/\/[^\s'"`)\\]+/i);
      const target = m ? LinkRules.registrableDomain(new URL(m[0]).hostname) : '';
      if (!target || target !== pageDomain) {
        return { id: 'fake-close-script', points: 5, text: `This looks like a close button, but its code opens ${target || 'another page'}.` };
      }
    }
    return null;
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
    // A brand's unconfirmed country domain (see rules.js "country-domain") is consistent
    // when the page you're on is the same company or the same country: drop the warning.
    const country = a.reasons.find((r) => r.id === 'country-domain');
    if (country && a.domain) {
      const pageDomain = LinkRules.registrableDomain(location.hostname);
      const suffixOf = LinkRules._internal.publicSuffixOf;
      if (pageDomain && (suffixOf(pageDomain) === suffixOf(a.domain) || LinkRules._internal.sameOwner(pageDomain, a.domain))) {
        const reasons = a.reasons.filter((r) => r !== country);
        const score = reasons.reduce((s, r) => s + r.points, 0);
        a = { ...a, reasons, score, level: LinkRules.levelFor(score) };
      }
    }
    const extra = domReasons(link, a);
    if (extra.length) {
      const reasons = extra.concat(a.reasons);
      const score = reasons.reduce((s, r) => s + r.points, 0);
      a = { ...a, reasons, score, level: LinkRules.levelFor(score), skipped: undefined };
    } else if (isRealClose(link, a)) {
      a = { ...a, realClose: true, skipped: undefined,
        reasons: [{ id: 'real-close', points: 0, text: 'This close button stays on this page: it doesn’t link to another site. (Scripts on the page could still change what it does.)' }] };
    }
    return a;
  }

  const siteOf = (u) => { try { return LinkRules.registrableDomain(new URL(u).hostname); } catch (e) { return '?'; } };

  /**
   * Redirect path of a short link, in the detailed view:
   *   Redirect path (2 hops): 1. bit.ly  2. t.co  3. parcel-check.pages.dev
   *   Redirect path (stopped at the 5-hop limit, final destination unknown): 1. … 6. …
   */
  function chainHtml(res, short) {
    if (!res) return '';
    const start = short ? esc(siteOf(short)) : 'This short link';
    if (res.checking) return '<div class="chain">Checking where this short link leads…</div>';
    if (res.disabled) return '<div class="chain">Short-link resolving is turned off.</div>';
    const chain = res.chain && res.chain.length ? res.chain : [short || res.original];
    const hops = chain.length - 1;
    const hopText = `${hops} hop${hops === 1 ? '' : 's'}`;
    const list = `<ol>${chain.map((u) => `<li>${esc(siteOf(u))}</li>`).join('')}</ol>`;
    if (res.blocked) return `<div class="chain">Redirect path (<span class="warn">stopped: it points to a private network address</span>):${list}</div>`;
    if (res.truncated) return `<div class="chain">Redirect path (<span class="warn">stopped at the ${res.maxHops || 5}-hop limit, final destination unknown</span>):${list}</div>`;
    if (res.timedOut) return `<div class="chain">Redirect path (<span class="warn">timed out after ${hopText}, final destination unknown</span>):${list}</div>`;
    if (res.error) return `<div class="chain">Could not follow ${start} (${esc(res.error)}).</div>`;
    if (hops < 1) return `<div class="chain">${start} did not redirect.</div>`;
    return `<div class="chain">Redirect path (${hopText}):${list}</div>`;
  }

  // ------------------------------------------------------------ links back to the site you're on
  // You already chose to visit this site, so a link that goes back to it (or that only
  // passes through it) isn't warned about for things like its ending (.online), free
  // hosting or http. Signs that the site itself impersonates someone are kept, though:
  // being on a site doesn't make it safe (e.g. a phishing page linking to its own login form).
  const SITE_IMPERSONATION = new Set(['known-phishing', 'typosquat', 'brand-in-host', 'userinfo', 'punycode', 'text-mismatch', 'download-exe']);
  // Rules about the address of the site itself (not where a redirect forwards you).
  const ORIGIN_HOST_RULES = new Set(['tld', 'free-hosting', 'many-subdomains', 'hyphens', 'http', 'port', 'credential-words', 'country-domain', 'ip-host', 'brand-in-path']);

  function pageDomain() {
    return /^https?:$/.test(location.protocol) ? LinkRules.registrableDomain(location.hostname) : '';
  }

  function applySameSite(a) {
    const page = pageDomain();
    if (!page || a.trusted || a.realClose) return a;
    const dest = LinkRules.destinationOf(a);
    const viaOrigin = a.domain === page; // the link's own address is this site
    if (dest !== page && !viaOrigin) return a;
    // Only the site's own signals count here, not those of a site it forwards to.
    const own = a.reasons.filter((r) => !/^(fwd|res):/.test(r.id));
    if (own.some((r) => SITE_IMPERSONATION.has(r.id))) return a;
    if (dest === page) {
      return { ...a, score: 0, level: 'none', sameSite: true,
        reasons: [{ id: 'same-site', points: 0, text: `Goes to ${page}, the site you're already on.` }] };
    }
    // Passes through this site and forwards elsewhere: judge only the destination.
    const reasons = a.reasons.filter((r) => !ORIGIN_HOST_RULES.has(r.id));
    const score = reasons.reduce((s, r) => s + r.points, 0);
    return { ...a, reasons, score, level: LinkRules.levelFor(score) };
  }

  function show(link) {
    if (!settings.enabled || !link.isConnected) return;
    if (!link.href || /^(mailto|tel|sms):/i.test(link.href)) return;
    const a = applySameSite(LinkRules.applyTrust(analyzeLink(link), settings.trustedDomains));
    if (a.skipped) return;
    if (currentLink && currentLink !== link) unmark(currentLink);
    currentLink = link;
    tipMode = 'full';

    const needsResolve = a.isShortener && settings.resolveShortLinks && !a.trusted;
    // Real close buttons get a green tooltip when highlighting is on (or safe links are shown).
    const showGreen = a.realClose && highlightMode() === 'hover';
    if (a.level === 'none' && !needsResolve && !settings.showSafe && !showGreen) { hide(); return; }

    render(a, needsResolve ? { checking: true } : null);
    position(link);
    outline(link, a);

    if (needsResolve) {
      chrome.runtime.sendMessage({ type: 'resolve', url: a.url }, (res) => {
        if (chrome.runtime.lastError || currentLink !== link) return;
        let final = a;
        if (res && res.finalUrl && res.finalUrl !== a.url && !res.blocked) {
          final = resolvedAnalysis(link, a, res);
        } else if (res && res.blocked) {
          // Say why the warning level went up, not just turn the tooltip red.
          const reasons = [{ id: 'resolve-blocked', points: 4, text: 'This short link tried to send you to a private network address (such as your router or company network).' }].concat(a.reasons);
          const score = a.score + 4;
          final = { ...a, reasons, score, level: LinkRules.levelFor(score) };
        }
        // Not followed to the end (hop limit, timeout): the real destination isn't known.
        if (res && (res.truncated || res.timedOut)) final = { ...final, unknownDest: true, hops: Math.max(0, (res.chain || []).length - 1) };
        render(final, res || { error: 'no answer' });
        position(link);
        outline(link, final); // the outline always matches what the tooltip says
      });
    }
  }

  /** Combine a short link's own analysis with its resolved destination. */
  function resolvedAnalysis(link, a, res) {
    const resolvedDomain = LinkRules.registrableDomain(new URL(res.finalUrl).hostname);
    // Link text that names a domain in the redirect path (e.g. "bit.ly link to UIC")
    // describes the short link itself, so it isn't compared with the destination.
    const chain = (res.chain || []).map((u) => { try { return LinkRules.registrableDomain(new URL(u).hostname); } catch (e) { return ''; } });
    let text = linkText(link);
    const shown = LinkRules._internal.domainFromText(text);
    if (shown && chain.includes(LinkRules.registrableDomain(shown))) text = '';
    const fin = LinkRules.analyze(res.finalUrl, text);
    // Clean destination: the short link fully resolved and the destination has no
    // warning signs, so being "shortened" is no longer a reason for caution.
    const clean = fin.score === 0 && !res.truncated && !res.timedOut && !res.error;
    const own = clean
      ? a.reasons.map((r) => (r.id === 'shortener' ? { ...r, points: 0, text: `Short link to ${resolvedDomain}. The destination has no warning signs.` } : r))
      : a.reasons;
    const reasons = own.concat(fin.reasons.map((r) => ({ ...r, id: 'res:' + r.id, text: 'Final destination: ' + r.text })));
    const score = reasons.reduce((s, r) => s + r.points, 0);
    return applySameSite(LinkRules.applyTrust({ ...a, reasons, score, level: LinkRules.levelFor(score),
      resolvedUrl: res.finalUrl, resolvedDomain, resolveMs: res.ms }, settings.trustedDomains));
  }

  // ------------------------------------------------------------ events (delegated: zero per-link cost on big pages)
  function linkFrom(target) {
    return target && target.closest ? target.closest('a[href], area[href]') : null;
  }

  document.addEventListener('mouseover', (e) => {
    lastPointer = { x: e.clientX, y: e.clientY };
    const link = linkFrom(e.target);
    if (!link || link === currentLink) return;
    clearTimeout(hoverTimer);
    hoverTimer = setTimeout(() => settingsReady.then(() => show(link)), HOVER_DELAY_MS);
  }, true);

  document.addEventListener('mouseout', (e) => {
    const link = linkFrom(e.target);
    if (!link) return;
    if (e.relatedTarget && link.contains(e.relatedTarget)) return;
    clearTimeout(hoverTimer);
    if (link !== currentLink) return;
    // Expanded details stay open (Close, Esc or a click outside closes them).
    if (tipMode === 'expanded') return;
    if (tipMode === 'compact') {
      // Hide right away, unless the cursor is heading onto the badge (or already over it).
      if (e.relatedTarget === hostEl) return;
      checkPointer(e.clientX, e.clientY);
      return;
    }
    hide();
  }, true);

  // Keyboard users: show on focus
  document.addEventListener('focusin', (e) => {
    const link = linkFrom(e.target);
    if (link) settingsReady.then(() => show(link));
  }, true);
  document.addEventListener('focusout', (e) => {
    if (linkFrom(e.target) === currentLink && tipMode !== 'expanded') hide();
  }, true);

  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') hide(); }, true);
  // Clicking outside the expanded details closes them.
  document.addEventListener('mousedown', (e) => {
    if (tipMode === 'expanded' && !e.composedPath().includes(hostEl)) hide();
  }, true);
  window.addEventListener('scroll', () => { if (currentLink && tipMode !== 'expanded') hide(); }, { passive: true, capture: true });

  // ------------------------------------------------------------ highlighting
  // "On hover" (default): the link under the pointer gets an outline in the colour of
  // its tooltip, taken from the tooltip's own final result (after unshortening too),
  // so the outline and the tooltip always agree. Removed when the pointer leaves.
  // "Off": no outlines. The outline is set through element.style, which works even on
  // pages whose CSP blocks injected <style> tags; the page's own outline is restored.
  const HL = {
    danger:     { outline: '2px solid #a50e0e', bg: 'rgba(217, 48, 37, 0.12)' },
    suspicious: { outline: '2px dashed #d93025', bg: '' },
    caution:    { outline: '2px dotted #b06000', bg: '' },
    realClose:  { outline: '2px solid #1e8e3e', bg: 'rgba(30, 142, 62, 0.12)' },
  };
  const marked = new Map(); // link -> its original inline outline/background

  /** Outline a hovered link to match its tooltip (or remove a stale outline). */
  function outline(link, a) {
    if (!settings.enabled || highlightMode() === 'off') { unmark(link); return; }
    const style = a.realClose ? HL.realClose : HL[a.level];
    if (style) applyOutline(link, style); else unmark(link);
  }

  function applyOutline(link, style) {
    if (!marked.has(link)) {
      marked.set(link, {
        outline: link.style.getPropertyValue('outline'), outlinePri: link.style.getPropertyPriority('outline'),
        offset: link.style.getPropertyValue('outline-offset'),
        bg: link.style.getPropertyValue('background-color'), bgPri: link.style.getPropertyPriority('background-color'),
      });
    }
    link.style.setProperty('outline', style.outline, 'important');
    link.style.setProperty('outline-offset', '1px');
    const saved = marked.get(link);
    if (style.bg) link.style.setProperty('background-color', style.bg, 'important');
    else link.style.setProperty('background-color', saved.bg, saved.bgPri); // e.g. danger -> suspicious
  }

  function unmark(link) {
    const s = marked.get(link);
    if (!s) return;
    link.style.setProperty('outline', s.outline, s.outlinePri);
    link.style.setProperty('outline-offset', s.offset);
    link.style.setProperty('background-color', s.bg, s.bgPri);
    marked.delete(link);
  }

  function unmarkAll() {
    for (const link of [...marked.keys()]) unmark(link);
  }

  /** Settings or rules changed: redo the outline of the link being hovered, if any. */
  function refreshHighlights() {
    unmarkAll();
    if (currentLink && lastRender) outline(currentLink, lastRender.a);
  }
})();
