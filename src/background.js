/*
 * Link Decipher — background service worker.
 *
 * Safe redirect resolver for shortened links:
 *   - HEAD requests; if a shortener rejects HEAD, one GET that is aborted as soon
 *     as the headers arrive (the page body is never downloaded)
 *   - no cookies / credentials, no referrer
 *   - at most MAX_HOPS redirects, hard timeout
 *   - refuses localhost / private / link-local targets at every hop (SSRF guard)
 *
 * MV3 note: fetch(..., {redirect: 'manual'}) returns an opaque response, so the
 * Location header cannot be read. Instead we let fetch follow redirects and
 * observe each hop with chrome.webRequest.onBeforeRedirect, aborting the
 * request as soon as a hop is unsafe or the hop limit is reached.
 */
importScripts('rules.js');

const MAX_HOPS = 5;
const TIMEOUT_MS = 4000;
const CACHE_TTL_MS = 30 * 60 * 1000;

const memCache = new Map();

// Hard SSRF guard: the webRequest listener below is observe-only (MV3), so by
// the time it fires the next hop may already be in flight. This session rule
// makes Chrome itself block any request *this extension's background worker*
// (tabId -1) makes to localhost / private / link-local ranges.
const IP_TAIL = '[0-9.]*([:/?#]|$)';
const PRIVATE_RULES = [
  { regexFilter: '^https?://(0|10|127)\\.' + IP_TAIL },
  { regexFilter: '^https?://192\\.168\\.' + IP_TAIL },
  { regexFilter: '^https?://169\\.254\\.' + IP_TAIL },
  { regexFilter: '^https?://172\\.(1[6-9]|2[0-9]|3[01])\\.' + IP_TAIL },
  { regexFilter: '^https?://100\\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\\.' + IP_TAIL },
  { regexFilter: '^https?://\\[' },                       // IPv6 literals
  { requestDomains: ['localhost', 'local', 'internal', 'lan', 'home.arpa'] },
].map((c, i) => ({
  id: i + 1,
  priority: 1,
  action: { type: 'block' },
  // tabIds [-1]: only requests NOT made by a web page, i.e. this extension's own background fetches
  condition: { ...c, tabIds: [-1], resourceTypes: ['xmlhttprequest', 'other'] },
}));
async function installPrivateNetworkBlock() {
  await chrome.declarativeNetRequest.updateSessionRules({
    removeRuleIds: PRIVATE_RULES.map((r) => r.id),
    addRules: PRIVATE_RULES,
  });
}
const ruleReady = installPrivateNetworkBlock().catch((e) => console.warn('DNR rule failed', e));
let current = null;          // the resolve in progress (resolves are serialized)
let queue = Promise.resolve();

chrome.webRequest.onBeforeRedirect.addListener(
  (d) => {
    if (!current || d.tabId !== -1) return; // tabId -1 = request made by this extension
    current.hops.push({ from: d.url, to: d.redirectUrl, status: d.statusCode });
    if (LinkRules.isPrivateTarget(d.redirectUrl)) {
      current.blocked = 'Redirect pointed to a private/internal network address — stopped.';
      current.ctrl.abort();
    } else if (current.hops.length >= MAX_HOPS) {
      current.truncated = true;
      current.ctrl.abort();
    }
  },
  { urls: ['<all_urls>'] }
);

async function getSettings() {
  const s = await chrome.storage.sync.get({ resolveShortLinks: true });
  return s;
}

/**
 * One request. For GET, the request is aborted as soon as the response headers
 * arrive, so the page body is never downloaded.
 */
async function fetchOnce(url, method, deadline) {
  const ctrl = new AbortController();
  current.ctrl = ctrl;
  const timer = setTimeout(() => { current.timedOut = true; ctrl.abort(); }, Math.max(0, deadline - Date.now()));
  try {
    const res = await fetch(url, {
      method,
      redirect: 'follow',
      credentials: 'omit',
      cache: 'no-store',
      referrerPolicy: 'no-referrer',
      signal: ctrl.signal,
    });
    if (method === 'GET') ctrl.abort(); // headers are all we need; drop the body
    return res;
  } finally {
    clearTimeout(timer);
  }
}

async function doResolve(url) {
  const t0 = performance.now();
  const deadline = Date.now() + TIMEOUT_MS;
  current = { url, hops: [], ctrl: null, blocked: null, truncated: false, timedOut: false };
  let finalUrl = url;
  let status = null;
  let error = null;
  let method = 'HEAD';
  try {
    let res = await fetchOnce(url, 'HEAD', deadline);
    // Some shorteners reject HEAD (403/405/501) without redirecting. Retry once with GET.
    if (res.status >= 400 && current.hops.length === 0) {
      method = 'GET';
      res = await fetchOnce(url, 'GET', deadline);
    }
    finalUrl = res.url || url;
    status = res.status;
  } catch (e) {
    if (!(e && e.name === 'AbortError')) error = String(e && e.message || e);
  }
  const c = current;
  current = null;
  if (c.hops.length) finalUrl = c.hops[c.hops.length - 1].to;
  return {
    ok: !error && !c.blocked,
    original: url,
    finalUrl,
    chain: [url, ...c.hops.map((h) => h.to)],
    status,
    method,
    blocked: c.blocked,
    truncated: c.truncated,
    timedOut: !!c.timedOut,
    error,
    ms: Math.round(performance.now() - t0),
  };
}

async function resolve(url) {
  const { resolveShortLinks } = await getSettings();
  if (!resolveShortLinks) return { ok: false, disabled: true, original: url };
  if (LinkRules.isPrivateTarget(url)) {
    return { ok: false, original: url, blocked: 'Refused: link points to a private/internal address.' };
  }
  const cached = memCache.get(url);
  if (cached && Date.now() - cached.at < CACHE_TTL_MS) return { ...cached.result, cached: true };

  await ruleReady;
  const p = queue.then(() => doResolve(url));
  queue = p.catch(() => {});
  const result = await p;
  memCache.set(url, { at: Date.now(), result });
  return result;
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg && msg.type === 'resolve' && typeof msg.url === 'string') {
    resolve(msg.url).then(sendResponse, (e) => sendResponse({ ok: false, error: String(e) }));
    return true; // async response
  }
  return false;
});
