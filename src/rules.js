/*
 * Inspect Hidden Links — deterministic rules engine.
 *
 * Pure function, no network, no DOM. Runs in the browser (content script)
 * and in Node (evaluation script), so the exact same rules are evaluated
 * in both places.
 *
 *   LinkRules.analyze(href, linkText?) -> {
 *     url, host, domain, score, level, reasons[], embeddedTarget, isShortener
 *   }
 */
(function (root) {
  'use strict';

  // ---------------------------------------------------------------- data

  const SHORTENERS = new Set([
    'bit.ly', 'bitly.com', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
    'rebrand.ly', 'cutt.ly', 'shorturl.at', 'rb.gy', 'tiny.cc', 'bl.ink', 'lnkd.in',
    't.ly', 'v.gd', 'qrco.de', 's.id', 'shorte.st', 'adf.ly', 'bit.do', 'clck.ru',
    'u.to', 'x.co', 'soo.gd', 'short.io', 'tiny.one', 'urlz.fr', 'surl.li', 'kutt.it',
    'amzn.to', 'youtu.be', 'fb.me', 'g.co', 'aka.ms', 'trib.al', 'dlvr.it', 'ift.tt',
  ]);

  // Shorteners run by the brand itself: still hidden, but lower risk.
  const FIRST_PARTY_SHORTENERS = new Set(['amzn.to', 'youtu.be', 'fb.me', 'g.co', 'aka.ms', 'lnkd.in', 't.co']);

  // TLDs heavily over-represented in phishing/abuse reports (Spamhaus, Interisle).
  const SUSPICIOUS_TLDS = new Set([
    'zip', 'mov', 'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'click', 'link', 'country',
    'kim', 'work', 'rest', 'cam', 'icu', 'buzz', 'sbs', 'cfd', 'bond', 'lol', 'mom',
    'quest', 'support', 'live', 'online', 'site', 'shop', 'vip', 'cyou', 'monster', 'fit',
  ]);

  const MULTI_PART_SUFFIXES = new Set([
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'ltd.uk', 'me.uk', 'com.au', 'net.au', 'org.au',
    'edu.au', 'gov.au', 'co.jp', 'ne.jp', 'or.jp', 'co.in', 'gov.in', 'com.br', 'com.cn',
    'co.nz', 'co.za', 'com.mx', 'com.tr', 'com.sg', 'com.hk', 'co.kr', 'com.tw', 'com.ar',
    'github.io', 'herokuapp.com', 'vercel.app', 'netlify.app', 'pages.dev', 'web.app',
    'firebaseapp.com', 'blogspot.com', 'azurewebsites.net', 'appspot.com', 'workers.dev',
    'glitch.me', 'repl.co', 'weebly.com', 'wixsite.com', '000webhostapp.com', 'ngrok.io',
    'ngrok-free.app', 'r2.dev', 'onrender.com',
  ]);

  // Free hosting platforms: anyone can create a subdomain, frequently abused.
  const FREE_HOSTING = new Set([
    'github.io', 'herokuapp.com', 'vercel.app', 'netlify.app', 'pages.dev', 'web.app',
    'firebaseapp.com', 'blogspot.com', 'azurewebsites.net', 'appspot.com', 'workers.dev',
    'glitch.me', 'repl.co', 'weebly.com', 'wixsite.com', '000webhostapp.com', 'ngrok.io',
    'ngrok-free.app', 'r2.dev', 'onrender.com',
  ]);

  // brand keyword -> official registrable domains
  const BRANDS = {
    paypal: ['paypal.com', 'paypal.me', 'paypalobjects.com'],
    apple: ['apple.com', 'icloud.com', 'apple.co'],
    icloud: ['icloud.com', 'apple.com'],
    microsoft: ['microsoft.com', 'live.com', 'office.com', 'microsoftonline.com', 'outlook.com', 'sharepoint.com', 'aka.ms', 'msn.com'],
    office365: ['office.com', 'microsoft.com', 'microsoftonline.com', 'office365.com'],
    outlook: ['outlook.com', 'live.com', 'office.com', 'microsoft.com'],
    google: ['google.com', 'youtube.com', 'gmail.com', 'goo.gl', 'g.co', 'googleusercontent.com', 'googleadservices.com', 'google.co.uk'],
    gmail: ['gmail.com', 'google.com'],
    amazon: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amzn.to', 'amazonaws.com', 'amazon.ca'],
    netflix: ['netflix.com'],
    facebook: ['facebook.com', 'fb.com', 'fb.me', 'facebook.net'],
    instagram: ['instagram.com'],
    whatsapp: ['whatsapp.com', 'wa.me'],
    chase: ['chase.com'],
    wellsfargo: ['wellsfargo.com'],
    bankofamerica: ['bankofamerica.com', 'bofa.com'],
    citibank: ['citi.com', 'citibank.com'],
    dropbox: ['dropbox.com'],
    docusign: ['docusign.com', 'docusign.net'],
    linkedin: ['linkedin.com', 'lnkd.in'],
    coinbase: ['coinbase.com'],
    binance: ['binance.com'],
    metamask: ['metamask.io'],
    steam: ['steampowered.com', 'steamcommunity.com'],
    steamcommunity: ['steamcommunity.com'],
    steampowered: ['steampowered.com'],
    usps: ['usps.com'],
    fedex: ['fedex.com'],
    dhl: ['dhl.com', 'dhl.de'],
    adobe: ['adobe.com'],
    github: ['github.com', 'githubusercontent.com', 'github.io'],
    venmo: ['venmo.com'],
    zelle: ['zellepay.com'],
    ebay: ['ebay.com'],
    walmart: ['walmart.com'],
    irs: ['irs.gov'],
  };

  const CREDENTIAL_WORDS = [
    'login', 'log-in', 'signin', 'sign-in', 'verify', 'verification', 'account', 'password',
    'secure', 'update', 'wallet', 'unlock', 'suspend', 'suspended', 'confirm', 'billing',
    'recover', 'authenticate', 'validation', 'webscr', 'credential', 'restore', 'seed',
  ];

  const REDIRECT_KEYS = new Set([
    'url', 'u', 'q', 'redirect', 'redirect_url', 'redirect_uri', 'redirecturl', 'redir',
    'next', 'target', 'dest', 'destination', 'to', 'goto', 'link', 'out', 'continue',
    'return', 'returnurl', 'return_to', 'adurl', 'r', 'href', 'forward', 'rurl', 'uri',
  ]);

  const DOWNLOAD_EXT = /\.(exe|scr|msi|bat|cmd|com|pif|vbs|vbe|js|jse|wsf|hta|ps1|jar|apk|dmg|pkg|iso|img|lnk|reg|docm|xlsm|pptm)$/i;
  const ARCHIVE_EXT = /\.(zip|rar|7z|tar|gz)$/i;

  // ---------------------------------------------------------------- helpers

  function isIPv4(host) {
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
  }

  function isIPHost(host) {
    return isIPv4(host) || host.startsWith('[');
  }

  /** Approximate registrable domain ("eTLD+1") without a full public suffix list. */
  function registrableDomain(host) {
    if (!host) return '';
    host = host.toLowerCase().replace(/\.$/, '');
    if (isIPHost(host)) return host;
    const labels = host.split('.');
    if (labels.length <= 2) return host;
    const lastTwo = labels.slice(-2).join('.');
    if (MULTI_PART_SUFFIXES.has(lastTwo)) return labels.slice(-3).join('.');
    return lastTwo;
  }

  function publicSuffixOf(domain) {
    const labels = domain.split('.');
    const lastTwo = labels.slice(-2).join('.');
    return labels.length >= 3 && MULTI_PART_SUFFIXES.has(lastTwo) ? lastTwo : labels[labels.length - 1];
  }

  function levenshtein(a, b) {
    if (a === b) return 0;
    if (Math.abs(a.length - b.length) > 2) return 3;
    const prev = new Array(b.length + 1);
    for (let j = 0; j <= b.length; j++) prev[j] = j;
    for (let i = 1; i <= a.length; i++) {
      let diag = prev[0];
      prev[0] = i;
      for (let j = 1; j <= b.length; j++) {
        const tmp = prev[j];
        prev[j] = Math.min(prev[j] + 1, prev[j - 1] + 1, diag + (a[i - 1] === b[j - 1] ? 0 : 1));
        diag = tmp;
      }
    }
    return prev[b.length];
  }

  /** Undo common look-alike substitutions: paypa1 -> paypal, rnicrosoft -> microsoft. */
  function normalizeHomoglyphs(s) {
    return s
      .replace(/rn/g, 'm').replace(/vv/g, 'w')
      .replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e')
      .replace(/4/g, 'a').replace(/5/g, 's').replace(/7/g, 't').replace(/\$/g, 's');
  }

  function isOfficial(brand, domain) {
    return BRANDS[brand].some((d) => domain === d || domain.endsWith('.' + d));
  }

  function domainFromText(text) {
    if (!text) return null;
    const m = text.trim().match(/(?:https?:\/\/)?((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?=[\/\s:?#]|$)/i);
    if (!m) return null;
    const host = m[1].toLowerCase();
    // Ignore things like "file.pdf" or "v1.2" that are not domains.
    if (/\.(pdf|png|jpe?g|gif|docx?|xlsx?|pptx?|txt|html?|php|aspx?)$/i.test(host)) return null;
    return host;
  }

  function safeDecode(s) {
    try { return decodeURIComponent(s); } catch (e) { return s; }
  }

  function findEmbeddedUrl(url) {
    for (const [key, raw] of url.searchParams) {
      let v = raw.trim();
      if (/^https?%3a/i.test(v)) v = safeDecode(v);
      const keyMatch = REDIRECT_KEYS.has(key.toLowerCase());
      if (/^https?:\/\//i.test(v) || (keyMatch && /^\/\/[^/]/.test(v))) {
        try {
          const inner = new URL(v.startsWith('//') ? 'https:' + v : v);
          return { key, url: inner };
        } catch (e) { /* not a URL */ }
      }
    }
    return null;
  }

  // ---------------------------------------------------------------- analysis

  function levelFor(score) {
    if (score >= 6) return 'danger';
    if (score >= 3) return 'suspicious';
    if (score >= 1) return 'caution';
    return 'none';
  }

  function analyze(href, linkText, depth) {
    depth = depth || 0;
    const t0 = (typeof performance !== 'undefined' ? performance : Date).now();
    const reasons = [];
    let embeddedTarget = null;
    let isShortener = false;
    const add = (id, points, text) => reasons.push({ id, points, text });

    let url;
    try {
      url = new URL(href);
    } catch (e) {
      return { url: href, host: '', domain: '', score: 0, level: 'none', reasons: [], skipped: 'unparseable' };
    }

    const scheme = url.protocol.replace(':', '').toLowerCase();

    if (scheme === 'mailto' || scheme === 'tel' || scheme === 'sms') {
      return { url: href, host: '', domain: '', score: 0, level: 'none', reasons: [], skipped: 'not-web' };
    }
    if (scheme === 'javascript') {
      add('js-scheme', 1, 'Clicking runs code on this page instead of opening a website.');
      return finish();
    }
    if (scheme === 'data') {
      add('data-scheme', 6, 'This link contains an entire hidden page (data: link). Attackers use these to show fake login forms.');
      return finish();
    }
    if (scheme === 'blob') {
      add('blob-scheme', 2, 'This link opens content generated by the page itself, not a normal website.');
      return finish();
    }
    if (scheme === 'file') {
      add('file-scheme', 3, 'This link opens a file on your computer or network.');
      return finish();
    }
    if (scheme !== 'http' && scheme !== 'https') {
      add('odd-scheme', 2, `Uses an unusual link type (${scheme}:) that may open another program.`);
      return finish();
    }

    const host = url.hostname.toLowerCase();
    const domain = registrableDomain(host);
    const labels = host.split('.');
    const tld = labels[labels.length - 1];
    const domainLabel = isIPHost(host) ? host : domain.slice(0, domain.length - publicSuffixOf(domain).length - 1);
    const pathAndQuery = (url.pathname + url.search).toLowerCase();
    const hasCredentialWords = CREDENTIAL_WORDS.some((w) => (host + pathAndQuery).includes(w));

    // 1. Credentials in URL: "https://paypal.com@evil.io" actually goes to evil.io
    if (url.username || url.password) {
      add('userinfo', 6, `Everything before the "@" is ignored — this really goes to ${host}.`);
    }

    // 2. Raw IP address
    if (isIPHost(host)) {
      add('ip-host', 4, 'Goes to a bare IP address instead of a named website.');
    }

    // 3. Punycode / internationalized look-alike domains
    if (labels.some((l) => l.startsWith('xn--'))) {
      add('punycode', 4, 'The address uses special international characters that can imitate normal letters (e.g. Cyrillic "а" vs Latin "a").');
    }

    // 4. Brand impersonation
    if (!isIPHost(host)) {
      const subdomainPart = labels.slice(0, labels.length - domain.split('.').length);
      const subTokens = subdomainPart.join('.').split(/[.-]/).filter(Boolean);

      for (const brand of Object.keys(BRANDS)) {
        if (isOfficial(brand, domain)) continue;

        // 4a. look-alike of the brand in any part of the main domain name
        const tokens = [domainLabel.replace(/-/g, '')].concat(domainLabel.split('-'));
        const lookalike = tokens.some((t) => {
          if (!t || t === brand || t.length < 4) return false;
          const variants = [normalizeHomoglyphs(t), normalizeHomoglyphs(t.replace(/1/g, 'i')), normalizeHomoglyphs(t.replace(/0/g, 'o').replace(/1/g, 'i').replace(/rn/g, 'm'))];
          if (variants.includes(brand)) return true;
          return brand.length >= 6 && (levenshtein(t, brand) === 1 || variants.some((v) => levenshtein(v, brand) === 1));
        });
        if (lookalike) {
          add('typosquat', 6, `"${domain}" looks like ${brand} but is not an official ${brand} website.`);
          break;
        }
        // 4b. brand in subdomain or main label of an unrelated site
        const inSub = subTokens.includes(brand) || (brand.length >= 6 && subdomainPart.some((l) => l.includes(brand)));
        const inMain = domainLabel.split('-').includes(brand) || (brand.length >= 6 && domainLabel.includes(brand));
        if (inSub || inMain) {
          add('brand-in-host', 5, `Mentions "${brand}" in the address, but the site is actually ${domain} — not ${brand}.`);
          break;
        }
        // 4c. brand in path together with credential words
        if (hasCredentialWords && new RegExp('(^|[^a-z])' + brand + '([^a-z]|$)').test(url.pathname.toLowerCase())) {
          add('brand-in-path', 3, `Page path mentions "${brand}" and account/login words, but the site is ${domain}.`);
          break;
        }
      }
    }

    // 5. Free hosting platforms (anyone can create a page)
    const suffix = publicSuffixOf(domain);
    if (FREE_HOSTING.has(suffix)) {
      add('free-hosting', hasCredentialWords ? 2 : 1, `Hosted on ${suffix}, a free service where anyone can create a page.`);
    }

    // 6. Suspicious TLD
    if (SUSPICIOUS_TLDS.has(tld)) {
      add('tld', 2, `Ends in ".${tld}", a domain ending commonly used in scams.`);
    }

    // 7. Excessive subdomains / hyphens
    const subCount = labels.length - domain.split('.').length;
    if (!isIPHost(host) && subCount >= 3) {
      add('many-subdomains', 2, `Has an unusually long address (${host}) that can hide the real site name.`);
    }
    if ((domainLabel.replace(/^xn--/, '').match(/-/g) || []).length >= 3) {
      add('hyphens', 1, 'The website name contains many hyphens, a common trick in fake addresses.');
    }

    // 8. Shortened URL
    isShortener = SHORTENERS.has(host) || SHORTENERS.has(domain);
    if (isShortener) {
      add('shortener', FIRST_PARTY_SHORTENERS.has(domain) ? 0 : 1,
        `Shortened link (${domain}) — the real destination is hidden.`);
    }

    // 9. No encryption, especially with login words
    if (scheme === 'http') {
      add('http', hasCredentialWords ? 2 : 1, hasCredentialWords
        ? 'Not encrypted (http) and mentions login/account — never enter passwords here.'
        : 'Not encrypted (http instead of https).');
    }

    // 10. Credential bait words on a non-official domain
    if (hasCredentialWords && !reasons.some((r) => r.id.startsWith('brand') || r.id === 'typosquat') && (SUSPICIOUS_TLDS.has(tld) || FREE_HOSTING.has(suffix) || isIPHost(host))) {
      add('credential-words', 2, 'Uses words like "login", "verify", or "account" on an untrusted kind of site.');
    }

    // 11. Non-standard port
    if (url.port && url.port !== '80' && url.port !== '443') {
      add('port', 1, `Uses an unusual network port (${url.port}).`);
    }

    // 12. Downloads
    const lastSeg = url.pathname.split('/').pop() || '';
    if (DOWNLOAD_EXT.test(lastSeg)) {
      add('download-exe', 2, `Downloads a file that can run programs on your computer (${lastSeg}).`);
    } else if (ARCHIVE_EXT.test(lastSeg)) {
      add('download-archive', 1, `Downloads a compressed file (${lastSeg}) that could contain programs.`);
    }

    // 13. Obfuscation: very long or heavily encoded
    const pctCount = (href.match(/%[0-9a-f]{2}/gi) || []).length;
    if (href.length > 250) add('long-url', 1, 'Extremely long address that can hide what it does.');
    if (pctCount > 15 || /%25[0-9a-f]{2}/i.test(href)) add('encoded', 1, 'Heavily encoded address that hides readable text.');

    // 14. Embedded redirect: tracker/open redirect forwarding somewhere else
    const emb = findEmbeddedUrl(url);
    if (emb && depth < 2) {
      const innerDomain = registrableDomain(emb.url.hostname);
      if (innerDomain && innerDomain !== domain) {
        const inner = analyze(emb.url.href, null, depth + 1);
        embeddedTarget = { url: emb.url.href, domain: innerDomain, score: inner.score, reasons: inner.reasons };
        add('embedded-redirect', 0, `Passes through ${domain} and then forwards you to ${innerDomain}.`);
        for (const r of inner.reasons) {
          add('fwd:' + r.id, r.points, 'Final destination: ' + r.text);
        }
      }
    }

    // 15. Link text shows one website but the link goes to another
    const shownHost = domainFromText(linkText);
    if (shownHost) {
      const shownDomain = registrableDomain(shownHost);
      const realDomains = [domain];
      if (embeddedTarget) realDomains.push(embeddedTarget.domain);
      if (shownDomain && !realDomains.includes(shownDomain) && !isShortener) {
        add('text-mismatch', 6, `The link text says "${shownDomain}" but it actually goes to ${embeddedTarget ? embeddedTarget.domain : domain}.`);
      }
    }

    return finish();

    function finish() {
      const score = reasons.reduce((s, r) => s + r.points, 0);
      const host2 = url ? url.hostname.toLowerCase() : '';
      const t1 = (typeof performance !== 'undefined' ? performance : Date).now();
      return {
        url: url ? url.href : href,
        host: host2,
        domain: registrableDomain(host2),
        score,
        level: levelFor(score),
        reasons: reasons.slice().sort((a, b) => b.points - a.points),
        embeddedTarget,
        isShortener,
        ms: t1 - t0,
      };
    }
  }

  // ---------------------------------------------------------------- private network check

  /** True if the URL targets localhost / private / link-local addresses (SSRF guard). */
  function isPrivateTarget(href) {
    let u;
    try { u = new URL(href); } catch (e) { return true; }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return true;
    const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal') || h.endsWith('.lan') || h.endsWith('.home.arpa')) return true;
    if (isIPv4(h)) {
      const [a, b] = h.split('.').map(Number);
      return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) ||
        (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
        (a === 100 && b >= 64 && b <= 127) || a >= 224;
    }
    if (h.includes(':')) {
      return h === '::' || h === '::1' || /^f[cd]/.test(h) || /^fe[89ab]/.test(h) || h.startsWith('::ffff:');
    }
    if (!h.includes('.')) return true; // single-label intranet names
    return false;
  }

  const api = { analyze, registrableDomain, isPrivateTarget, levelFor, SHORTENERS, _internal: { levenshtein, normalizeHomoglyphs, domainFromText } };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.LinkRules = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
