/*
 * Link Decipher — deterministic rules engine.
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

  // Used only if the bundled Public Suffix List (psl.js) isn't loaded: the most common
  // two-part country endings. Normally the full PSL below is used instead.
  const FALLBACK_SUFFIXES = [
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'ltd.uk', 'me.uk', 'com.au', 'net.au', 'org.au',
    'edu.au', 'gov.au', 'co.jp', 'ne.jp', 'or.jp', 'co.in', 'gov.in', 'com.br', 'com.cn',
    'co.nz', 'co.za', 'com.mx', 'com.tr', 'com.sg', 'com.hk', 'co.kr', 'com.tw', 'com.ar',
    'com.my', 'co.id', 'co.il', 'com.ph', 'co.th', 'com.vn', 'com.pk', 'com.ng', 'co.ke',
    'com.eg', 'com.sa', 'com.pe', 'com.ua', 'co.at',
  ];

  // Free hosting platforms: anyone can create a subdomain, frequently abused.
  // Each also counts as a public suffix (alice.github.io and bob.github.io are different
  // sites), even if the Public Suffix List doesn't have it.
  const FREE_HOSTING = new Set([
    'github.io', 'herokuapp.com', 'vercel.app', 'netlify.app', 'pages.dev', 'web.app',
    'firebaseapp.com', 'blogspot.com', 'azurewebsites.net', 'appspot.com', 'workers.dev',
    'glitch.me', 'repl.co', 'weebly.com', 'wixsite.com', '000webhostapp.com', 'ngrok.io',
    'ngrok-free.app', 'r2.dev', 'onrender.com', 'duckdns.org', 'craftum.io', 'pinata.cloud', 'dweb.link',
    // Google file hosting anyone can upload to (path-based: storage.googleapis.com/anyone/page.html)
    'storage.googleapis.com', 'firebasestorage.googleapis.com',
  ]);

  // brand keyword -> official registrable domains
  const BRANDS = {
    paypal: ['paypal.com', 'paypal.me', 'paypalobjects.com'],
    apple: ['apple.com', 'icloud.com', 'apple.co'],
    icloud: ['icloud.com', 'apple.com'],
    microsoft: ['microsoft.com', 'live.com', 'office.com', 'microsoftonline.com', 'outlook.com', 'sharepoint.com', 'aka.ms', 'msn.com'],
    office365: ['office.com', 'microsoft.com', 'microsoftonline.com', 'office365.com'],
    outlook: ['outlook.com', 'live.com', 'office.com', 'microsoft.com'],
    google: ['google.com', 'youtube.com', 'gmail.com', 'goo.gl', 'g.co', 'googleusercontent.com', 'googleadservices.com', 'googleblog.com', 'withgoogle.com', 'google.dev'],
    youtube: ['youtube.com', 'youtu.be', 'google.com'],
    twitter: ['twitter.com', 'x.com', 't.co'],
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
    github: ['github.com', 'githubusercontent.com', 'github.io', 'githubstatus.com', 'githubassets.com'],
    venmo: ['venmo.com'],
    zelle: ['zellepay.com'],
    ebay: ['ebay.com'],
    walmart: ['walmart.com'],
    irs: ['irs.gov'],
  };

  // Country endings a brand may use for its local site (amazon.de, amazon.co.jp).
  // Only real country markets: "vanity" ccTLDs sold as generic endings (.co, .io, .me,
  // .ly, .to, .tv, .ai, .cc ...) and the free abuse-heavy ones (.tk, .ml, .ga ...) are left out.
  const COUNTRY_CODES = new Set([
    'uk', 'de', 'fr', 'it', 'es', 'nl', 'be', 'at', 'ch', 'se', 'no', 'dk', 'fi', 'ie', 'pl',
    'pt', 'cz', 'sk', 'gr', 'hu', 'ro', 'bg', 'hr', 'si', 'lt', 'lv', 'ee', 'is', 'lu', 'ca',
    'mx', 'br', 'ar', 'cl', 'pe', 'jp', 'cn', 'in', 'au', 'nz', 'sg', 'hk', 'tw', 'kr', 'za',
    'tr', 'ae', 'sa', 'eg', 'il', 'ru', 'ua', 'id', 'my', 'ph', 'th', 'vn', 'pk', 'ng', 'ke',
  ]);

  // Ordinary words one letter away from a brand that the first-letter rule doesn't
  // already exclude (found by scanning a 233k-word English dictionary).
  const NOT_LOOKALIKES = new Set(['twister', 'papal', 'titter', 'amazona']);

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

  // ---------------------------------------------------------------- public suffixes (sites)
  //
  // What one "site" is comes from the Public Suffix List (PSL, https://publicsuffix.org/),
  // the list browsers use: "paypal.co.uk", "shop.com.co" and "alice.github.io" are each
  // one site. The PSL is bundled as psl.js (rules/build_psl.js) and can be replaced by a
  // newer copy from a rule update (setSuffixList).

  // Suffix tables: rule -> 'icann' (real registries) or 'private' (a company that lets
  // anyone take a subdomain, e.g. github.io).
  let SUFFIX = { rules: new Map(), wildcards: new Map(), exceptions: new Set(), version: '' };

  function buildSuffixTables(psl) {
    const t = { rules: new Map(), wildcards: new Map(), exceptions: new Set(), version: (psl && psl.version) || '' };
    if (psl && psl.icann) {
      for (const section of ['icann', 'private']) {
        const s = psl[section] || {};
        (s.rules || []).forEach((r) => t.rules.set(r, section));
        (s.wildcards || []).forEach((r) => t.wildcards.set(r, section));
        (s.exceptions || []).forEach((r) => t.exceptions.add(r));
      }
    } else {
      FALLBACK_SUFFIXES.forEach((r) => t.rules.set(r, 'icann'));
    }
    FREE_HOSTING.forEach((r) => { if (!t.rules.has(r)) t.rules.set(r, 'private'); });
    return t;
  }

  /**
   * The public suffix of a hostname, by the PSL algorithm: the longest matching rule wins,
   * "*.x" matches any one label under x, "!y" cancels a wildcard for y, and an unknown
   * ending counts as a one-label suffix. Returns { suffix, section }.
   * icannOnly ignores company-run (private) rules: the registry's ending only.
   */
  function suffixInfo(host, icannOnly) {
    const labels = host.split('.');
    const ok = (section) => !icannOnly || section === 'icann';
    for (let i = 0; i < labels.length; i++) { // longest candidate first
      const cand = labels.slice(i).join('.');
      if (SUFFIX.exceptions.has(cand)) return { suffix: labels.slice(i + 1).join('.'), section: 'icann' };
      if (SUFFIX.rules.has(cand) && ok(SUFFIX.rules.get(cand))) return { suffix: cand, section: SUFFIX.rules.get(cand) };
      const parent = labels.slice(i + 1).join('.');
      if (parent && SUFFIX.wildcards.has(parent) && ok(SUFFIX.wildcards.get(parent))) return { suffix: cand, section: SUFFIX.wildcards.get(parent) };
    }
    return { suffix: labels[labels.length - 1], section: 'icann' };
  }

  /**
   * A hostname that is itself a company-run public ending (storage.googleapis.com,
   * s3.amazonaws.com): a shared platform where anyone publishes under a path
   * (storage.googleapis.com/anyone/page.html). Returns the ending, or null.
   */
  function sharedPlatformHost(host) {
    const info = suffixInfo(host);
    return info.suffix === host && info.section === 'private' && host.includes('.') ? host : null;
  }

  /** The site name to check for brand names: the label before the ending ("paypal" in paypal.co.uk).
   *  For a shared platform host, the label before the registry's ending ("googleapis"). */
  function siteLabel(domain) {
    let suffix = publicSuffixOf(domain);
    if (suffix === domain) suffix = suffixInfo(domain, true).suffix;
    if (suffix === domain) return domain;
    const rest = domain.slice(0, domain.length - suffix.length - 1);
    return rest.slice(rest.lastIndexOf('.') + 1);
  }

  /** The site a hostname belongs to ("eTLD+1"): login.paypal.co.uk -> paypal.co.uk. */
  function registrableDomain(host) {
    if (!host) return '';
    host = host.toLowerCase().replace(/\.$/, '');
    if (isIPHost(host)) return host;
    const { suffix } = suffixInfo(host);
    if (host === suffix) return host; // the hostname is itself a public suffix (e.g. "github.io")
    const labels = host.split('.');
    return labels.slice(labels.length - suffix.split('.').length - 1).join('.');
  }

  /** The public ending of a domain: paypal.co.uk -> co.uk, alice.github.io -> github.io. */
  function publicSuffixOf(domain) {
    return suffixInfo(domain).suffix;
  }

  /** True when the ending belongs to a real registry (ICANN), not a company's free subdomains. */
  function isIcannSuffix(suffix) {
    const info = suffixInfo('x.' + suffix);
    return info.suffix === suffix && info.section === 'icann';
  }

  /** The bundled PSL: a global in the browser (psl.js loaded first), a module in Node. */
  function bundledPsl() {
    if (root.LinkDecipherPSL) return root.LinkDecipherPSL;
    if (typeof require === 'function') {
      try { return require('./psl.js'); } catch (e) { /* not available: fallback list */ }
    }
    return null;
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

  /**
   * True for a real country ending: "de", "uk", or "co.jp" / "com.au" style, run by the
   * country's registry. Company-run look-alikes such as "com.de" (anyone can rent
   * amazon.com.de) don't count.
   */
  function isCountrySuffix(suffix) {
    if (COUNTRY_CODES.has(suffix)) return true;
    const p = suffix.split('.');
    return p.length === 2 && (p[0] === 'co' || p[0] === 'com') && COUNTRY_CODES.has(p[1]) && isIcannSuffix(suffix);
  }

  /**
   * Official if the domain (a site, from registrableDomain) is one of the brand's listed
   * domains, or the brand's exact name directly followed by a country ending (amazon.de,
   * amazon.co.jp). Anything in between (amazon-login.de, amazon.secure.de) is not official.
   * Subdomains people rent on a brand's platform (alice.github.io, bucket.s3.amazonaws.com)
   * are sites of their own under the PSL, so they don't count as the brand.
   */
  function isOfficial(brand, domain) {
    if (BRANDS[brand].includes(domain)) return true;
    const suffix = publicSuffixOf(domain);
    if (!isCountrySuffix(suffix)) return false;
    const label = domain.slice(0, domain.length - suffix.length - 1);
    return label === brand || label === BRANDS[brand][0].split('.')[0];
  }

  /**
   * Brand whose name + a country ending this domain is (e.g. chase.pl -> "chase"), when the
   * domain isn't one of the brand's listed domains. Such domains are treated as the brand's
   * country site, but brands don't own their name in every country, so it can't be confirmed.
   */
  function unconfirmedCountryBrand(domain) {
    return Object.keys(BRANDS).find((b) =>
      !BRANDS[b].includes(domain) && isOfficial(b, domain)) || null;
  }

  /** Two domains belong to the same company (amazon.com / amazon.de, twitter.com / x.com). */
  function sameOwner(a, b) {
    if (a === b) return true;
    return Object.keys(BRANDS).some((brand) => isOfficial(brand, a) && isOfficial(brand, b));
  }

  // ---- internationalized domain names

  /** RFC 3492 punycode decoder ("pple-43d" -> "аpple"). Returns null if malformed. */
  function punycodeDecode(input) {
    const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
    const adapt = (delta, numPoints, first) => {
      delta = first ? Math.floor(delta / damp) : delta >> 1;
      delta += Math.floor(delta / numPoints);
      let k = 0;
      while (delta > ((base - tMin) * tMax) >> 1) { delta = Math.floor(delta / (base - tMin)); k += base; }
      return k + Math.floor(((base - tMin + 1) * delta) / (delta + skew));
    };
    let n = 128, i = 0, bias = 72;
    const out = [];
    const b = Math.max(0, input.lastIndexOf('-'));
    for (let j = 0; j < b; j++) out.push(input.charCodeAt(j));
    for (let idx = b > 0 ? b + 1 : 0; idx < input.length;) {
      const oldi = i;
      let w = 1;
      for (let k = base; ; k += base) {
        if (idx >= input.length) return null;
        const c = input.charCodeAt(idx++);
        const d = c >= 48 && c <= 57 ? c - 22 : c >= 97 && c <= 122 ? c - 97 : c >= 65 && c <= 90 ? c - 65 : base;
        if (d >= base) return null;
        i += d * w;
        const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
        if (d < t) break;
        w *= base - t;
      }
      const len = out.length + 1;
      bias = adapt(i - oldi, len, oldi === 0);
      n += Math.floor(i / len);
      i %= len;
      if (n > 0x10ffff) return null;
      out.splice(i++, 0, n);
    }
    return String.fromCodePoint(...out);
  }

  function decodeLabel(label) {
    return label.startsWith('xn--') ? (punycodeDecode(label.slice(4)) || label) : label;
  }

  // Cyrillic / Greek letters that look identical to Latin ones.
  const CONFUSABLES = {
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j',
    'ԁ': 'd', 'һ': 'h', 'ӏ': 'l', 'ѕ': 's', 'ԛ': 'q', 'ԝ': 'w', 'ь': 'b', 'п': 'n', 'т': 't', 'к': 'k', 'м': 'm', 'в': 'b', 'н': 'h',
    'ο': 'o', 'α': 'a', 'ν': 'v', 'ι': 'i', 'κ': 'k', 'τ': 't', 'ρ': 'p', 'υ': 'u', 'ε': 'e', 'χ': 'x', 'β': 'b',
  };

  function scriptOf(ch) {
    const c = ch.codePointAt(0);
    if (c < 0x80) return /[a-z]/.test(ch) ? 'latin' : null; // digits and "-" are neutral
    if ((c >= 0xc0 && c <= 0x24f) || (c >= 0x1e00 && c <= 0x1eff)) return 'latin';
    if (c >= 0x370 && c <= 0x3ff) return 'greek';
    if (c >= 0x400 && c <= 0x52f) return 'cyrillic';
    return 'other';
  }

  /**
   * A decoded label is deceptive if it mixes Latin with Cyrillic/Greek ("аpple"), or is
   * written entirely in letters that imitate Latin ones ("аррӏе"). A domain fully in one
   * real script (bücher.ch, яндекс.рф, 例子.中国) is not deceptive.
   */
  function isDeceptiveLabel(decoded) {
    const chars = [...decoded];
    const scripts = new Set(chars.map(scriptOf).filter(Boolean));
    const lookalikeScripts = ['cyrillic', 'greek'].filter((s) => scripts.has(s));
    if (lookalikeScripts.length && (scripts.has('latin') || lookalikeScripts.length > 1)) return true;
    if (lookalikeScripts.length) {
      const letters = chars.filter((c) => scriptOf(c));
      return letters.length > 0 && letters.every((c) => CONFUSABLES[c]);
    }
    return false;
  }

  /** What a label looks like to a reader: accents dropped, look-alike letters mapped to Latin. */
  function skeleton(decoded) {
    return [...decoded.normalize('NFD').replace(/[̀-ͯ]/g, '')]
      .map((c) => CONFUSABLES[c] || c).join('').toLowerCase();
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
    // Result for links that aren't analyzed further. Includes the timing (ms) like
    // every other result, so callers can rely on it (e.g. "Show timing").
    const skip = (why) => ({ url: href, host: '', domain: '', score: 0, level: 'none', reasons: [], skipped: why,
      ms: (typeof performance !== 'undefined' ? performance : Date).now() - t0 });

    let url;
    try {
      url = new URL(href);
    } catch (e) {
      return skip('unparseable');
    }

    const scheme = url.protocol.replace(':', '').toLowerCase();

    if (scheme === 'mailto' || scheme === 'tel' || scheme === 'sms') {
      return skip('not-web');
    }
    if (scheme === 'javascript') {
      // "javascript:void(0)" and plain function calls are how normal sites build menus,
      // tabs and close buttons, so they aren't warnings by themselves. Only code that
      // sends you to another site, or hides what it does, is flagged. (Fake ad-close
      // buttons are caught by the page checks in content.js, which look at what the
      // button claims to be.)
      const code = safeDecode(href.slice(href.indexOf(':') + 1)).trim();
      const target = code.match(/https?:\/\/[^\s'"`)\\]+/i);
      if (target && depth < 2) {
        const inner = analyze(target[0], null, depth + 1);
        if (inner.domain) {
          embeddedTarget = { url: inner.url, domain: inner.domain, score: inner.score, reasons: inner.reasons };
          add('js-navigates', 1, `Clicking runs page code that opens ${inner.domain}.`);
          for (const r of inner.reasons) add('fwd:' + r.id, r.points, 'Final destination: ' + r.text);
        }
      }
      if (/\b(eval|atob|unescape|fromCharCode|document\.write)\b|\\x[0-9a-f]{2}|\\u[0-9a-f]{4}/i.test(code)) {
        add('js-obfuscated', 3, 'Clicking runs hidden (encoded) code, a common trick to disguise where a link goes.');
      }
      if (!reasons.length) {
        return skip('page-script');
      }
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
    const domainLabel = isIPHost(host) ? host : siteLabel(domain);
    const pathAndQuery = (url.pathname + url.search).toLowerCase();
    const hasCredentialWords = CREDENTIAL_WORDS.some((w) => (host + pathAndQuery).includes(w));

    // 0. On the downloaded list of reported phishing sites (only after a rule update)
    if (KNOWN_PHISHING.size && (KNOWN_PHISHING.has(host) || KNOWN_PHISHING.has(domain))) {
      add('known-phishing', 6, `${host} is on the latest list of reported phishing sites.`);
    }

    // 1. Credentials in URL: "https://paypal.com@evil.io" actually goes to evil.io
    if (url.username || url.password) {
      add('userinfo', 6, `Everything before the "@" is ignored — this really goes to ${host}.`);
    }

    // 2. Raw IP address
    if (isIPHost(host)) {
      add('ip-host', 4, 'Goes to a bare IP address instead of a named website.');
    }

    // 3. Punycode / internationalized look-alike domains
    //    Only when letters from different alphabets are mixed, not for every non-English domain.
    if (labels.some((l) => l.startsWith('xn--') && isDeceptiveLabel(decodeLabel(l)))) {
      add('punycode', 4, 'The address uses special international characters that can imitate normal letters (e.g. Cyrillic "а" vs Latin "a").');
    }

    // 4. Brand impersonation
    if (!isIPHost(host)) {
      const subdomainPart = labels.slice(0, labels.length - domain.split('.').length);
      const subTokens = subdomainPart.join('.').split(/[.-]/).filter(Boolean);

      for (const brand of Object.keys(BRANDS)) {
        if (isOfficial(brand, domain)) continue;

        // 4a. look-alike of the brand in any part of the main domain name
        //     The label is compared as it looks on screen (international letters mapped to Latin).
        const visible = skeleton(decodeLabel(domainLabel));
        const tokens = [visible.replace(/-/g, '')].concat(visible.split('-'));
        const lookalike = tokens.some((t) => {
          if (!t || t.length < 4 || NOT_LOOKALIKES.has(t)) return false;
          if (t === brand) return visible !== domainLabel; // exact name, but spelled with look-alike characters
          const variants = [normalizeHomoglyphs(t), normalizeHomoglyphs(t.replace(/1/g, 'i')), normalizeHomoglyphs(t.replace(/0/g, 'o').replace(/1/g, 'i').replace(/rn/g, 'm'))];
          if (variants.includes(brand)) return true;
          // One-letter typos: the first letter must match (finance/binance and
          // cloud/icloud are different words, not typos).
          return brand.length >= 6 && [t].concat(variants).some((v) => v[0] === brand[0] && levenshtein(v, brand) === 1);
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

    // 4d. Brand name + country ending that isn't on the brand's list (chase.pl, amazon.pl)
    const countryBrand = isIPHost(host) ? null : unconfirmedCountryBrand(domain);
    if (countryBrand) {
      const name = countryBrand.charAt(0).toUpperCase() + countryBrand.slice(1);
      add('country-domain', 1, `Link Decipher can't confirm that ${domain} belongs to ${name}: companies don't own their name in every country. Check that the country ending (.${publicSuffixOf(domain)}) matches the site you came from.`);
    }

    // 5. Free hosting platforms (anyone can publish a page). The platform's own root
    //    domain counts too, for path-based gateways like ipfs.io/ipfs/...
    const suffix = publicSuffixOf(domain);
    let freeHost = null;
    for (const f of FREE_HOSTING) if (host === f || host.endsWith('.' + f)) { freeHost = f; break; }
    // Path-based shared hosting (storage.googleapis.com/anyone/...), from the PSL's private section.
    if (!freeHost) freeHost = sharedPlatformHost(host);
    if (freeHost) {
      add('free-hosting', 3, `Hosted on ${freeHost}, a free service where anyone can publish a page. Don't enter passwords unless you know who runs it.`);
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
    if (hasCredentialWords && !reasons.some((r) => r.id.startsWith('brand') || r.id === 'typosquat') && (SUSPICIOUS_TLDS.has(tld) || freeHost || isIPHost(host))) {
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
      if (shownDomain && !realDomains.some((d) => sameOwner(shownDomain, d)) && !isShortener) {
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

  // ---------------------------------------------------------------- downloadable rule updates
  //
  // A rule update is DATA ONLY (lists of brands, shorteners, endings, words, reported
  // phishing hosts), never code, so it can't change how the engine works. It can only
  // add to the built-in lists; it can't remove built-in entries. Format:
  //
  //   { "format": 1, "version": "2026-11-29.1", "published": "2026-11-29",
  //     "add": { "brands": { "stripe": ["stripe.com"] }, "shorteners": ["sho.rt"],
  //              "suspiciousTlds": ["foo"], "freeHosting": ["host.app"], "notLookalikes": ["word"],
  //              "credentialWords": ["passcode"], "knownPhishing": ["evil-login.example.top"] } }

  const KNOWN_PHISHING = new Set();

  const UPDATE_LIMITS = { brands: 500, brandDomains: 20, list: 2000, knownPhishing: 50000 };
  const RX = {
    domain: /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/,
    tld: /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/,
    word: /^[a-z0-9-]{3,30}$/,
    brand: /^[a-z0-9]{4,30}$/,
    version: /^[\w.-]{1,40}$/,
    suffix: /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*$/,
  };
  // A Public Suffix List in a rule update replaces the bundled one, so it must look complete.
  const PSL_LIMITS = { max: 40000, minIcannRules: 1000, mustHave: ['com', 'net', 'org', 'co.uk', 'github.io'] };

  // Snapshot of the built-in lists, so every update starts from the same base.
  const BUILTIN = {
    shorteners: [...SHORTENERS], suspiciousTlds: [...SUSPICIOUS_TLDS], freeHosting: [...FREE_HOSTING],
    notLookalikes: [...NOT_LOOKALIKES], credentialWords: CREDENTIAL_WORDS.slice(),
    brands: JSON.parse(JSON.stringify(BRANDS)),
    psl: bundledPsl(),
  };
  SUFFIX = buildSuffixTables(BUILTIN.psl);

  /** Check a Public Suffix List from a rule update. Returns the cleaned copy or throws. */
  function cleanPsl(p) {
    if (!p || typeof p !== 'object' || Array.isArray(p)) throw new Error('"psl" must be an object');
    const out = { version: typeof p.version === 'string' && RX.version.test(p.version) ? p.version : '' };
    let total = 0;
    for (const section of ['icann', 'private']) {
      const s = p[section] || {};
      if (typeof s !== 'object' || Array.isArray(s)) throw new Error(`"psl.${section}" must be an object`);
      out[section] = {};
      for (const group of ['rules', 'wildcards', 'exceptions']) {
        out[section][group] = cleanList(s[group], RX.suffix, PSL_LIMITS.max);
        total += out[section][group].length;
      }
    }
    if (total > PSL_LIMITS.max) throw new Error(`the suffix list has more than ${PSL_LIMITS.max} rules`);
    if (out.icann.rules.length < PSL_LIMITS.minIcannRules) throw new Error('the suffix list looks incomplete');
    const all = new Set([...out.icann.rules, ...out.private.rules]);
    const missing = PSL_LIMITS.mustHave.find((x) => !all.has(x));
    if (missing) throw new Error(`the suffix list is missing "${missing}"`);
    return out;
  }

  function cleanList(v, rx, max) {
    if (v === undefined) return [];
    if (!Array.isArray(v)) throw new Error('expected a list');
    if (v.length > max) throw new Error(`more than ${max} entries`);
    const out = [];
    for (const x of v) {
      const s = String(x).trim().toLowerCase();
      if (!rx.test(s)) throw new Error(`invalid entry "${String(x).slice(0, 60)}"`);
      out.push(s);
    }
    return [...new Set(out)];
  }

  /**
   * Check a downloaded rule update. Returns { ok: true, clean, counts } or { ok: false, error }.
   * Anything malformed rejects the whole file, so a broken download changes nothing.
   */
  function validateRuleUpdate(data) {
    try {
      if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('not a rules file');
      if (data.format !== 1) throw new Error('unsupported format (expected "format": 1)');
      if (typeof data.version !== 'string' || !RX.version.test(data.version)) throw new Error('missing or invalid "version"');
      const add = data.add || {};
      if (typeof add !== 'object' || Array.isArray(add)) throw new Error('"add" must be an object');

      const brands = {};
      const rawBrands = add.brands || {};
      if (typeof rawBrands !== 'object' || Array.isArray(rawBrands)) throw new Error('"brands" must be an object');
      const keys = Object.keys(rawBrands);
      if (keys.length > UPDATE_LIMITS.brands) throw new Error(`more than ${UPDATE_LIMITS.brands} brands`);
      for (const k of keys) {
        const key = k.toLowerCase();
        if (!RX.brand.test(key)) throw new Error(`invalid brand name "${k.slice(0, 40)}"`);
        const domains = cleanList(rawBrands[k], RX.domain, UPDATE_LIMITS.brandDomains);
        if (!domains.length) throw new Error(`brand "${key}" has no domains`);
        brands[key] = domains;
      }

      const clean = {
        format: 1,
        version: data.version,
        published: typeof data.published === 'string' ? data.published.slice(0, 40) : '',
        add: {
          brands,
          shorteners: cleanList(add.shorteners, RX.domain, UPDATE_LIMITS.list),
          suspiciousTlds: cleanList(add.suspiciousTlds, RX.tld, UPDATE_LIMITS.list),
          freeHosting: cleanList(add.freeHosting, RX.domain, UPDATE_LIMITS.list),
          notLookalikes: cleanList(add.notLookalikes, RX.word, UPDATE_LIMITS.list),
          credentialWords: cleanList(add.credentialWords, RX.word, UPDATE_LIMITS.list),
          // Never list a whole shared platform or a brand's own site as phishing
          // (e.g. "github.io" or "sites.google.com" would flag every page on it).
          knownPhishing: cleanList(add.knownPhishing, RX.domain, UPDATE_LIMITS.knownPhishing).filter((h) => {
            const d = registrableDomain(h);
            return !FREE_HOSTING.has(h) && !BUILTIN.freeHosting.includes(d) &&
              !Object.values(BUILTIN.brands).some((list) => list.includes(d));
          }),
        },
      };
      if (data.psl !== undefined) clean.psl = cleanPsl(data.psl);
      const counts = {};
      for (const [k, v] of Object.entries(clean.add)) counts[k] = Array.isArray(v) ? v.length : Object.keys(v).length;
      counts.suffixes = clean.psl ? Object.values(clean.psl).reduce((n, s) => n + (typeof s === 'object' ? s.rules.length + s.wildcards.length + s.exceptions.length : 0), 0) : 0;
      return { ok: true, clean, counts };
    } catch (e) {
      return { ok: false, error: e.message };
    }
  }

  function refill(set, items) { set.clear(); for (const x of items) set.add(x); }

  /** Go back to the built-in lists only. */
  function resetRuleUpdate() {
    refill(SHORTENERS, BUILTIN.shorteners);
    refill(SUSPICIOUS_TLDS, BUILTIN.suspiciousTlds);
    refill(FREE_HOSTING, BUILTIN.freeHosting);
    refill(NOT_LOOKALIKES, BUILTIN.notLookalikes);
    CREDENTIAL_WORDS.length = 0; CREDENTIAL_WORDS.push(...BUILTIN.credentialWords);
    for (const k of Object.keys(BRANDS)) delete BRANDS[k];
    Object.assign(BRANDS, JSON.parse(JSON.stringify(BUILTIN.brands)));
    KNOWN_PHISHING.clear();
    SUFFIX = buildSuffixTables(BUILTIN.psl);
  }

  /** Apply a rule update (validated first). Always starts from the built-in lists. */
  function applyRuleUpdate(data) {
    const v = validateRuleUpdate(data);
    if (!v.ok) return v;
    resetRuleUpdate();
    const add = v.clean.add;
    for (const [k, domains] of Object.entries(add.brands)) BRANDS[k] = [...new Set((BRANDS[k] || []).concat(domains))];
    add.shorteners.forEach((x) => SHORTENERS.add(x));
    add.suspiciousTlds.forEach((x) => SUSPICIOUS_TLDS.add(x));
    add.freeHosting.forEach((x) => FREE_HOSTING.add(x));
    add.notLookalikes.forEach((x) => NOT_LOOKALIKES.add(x));
    add.credentialWords.forEach((x) => { if (!CREDENTIAL_WORDS.includes(x)) CREDENTIAL_WORDS.push(x); });
    add.knownPhishing.forEach((x) => KNOWN_PHISHING.add(x));
    // A newer Public Suffix List from the update replaces the bundled one.
    SUFFIX = buildSuffixTables(v.clean.psl || BUILTIN.psl);
    return v;
  }

  /** Version and size of the suffix list in use, for the popup. */
  function suffixListInfo() {
    return { version: SUFFIX.version || '', rules: SUFFIX.rules.size + SUFFIX.wildcards.size + SUFFIX.exceptions.size, bundled: !!BUILTIN.psl };
  }

  // ---------------------------------------------------------------- user trust list

  /** "https://www.Example.com/x" -> "example.com". Returns '' if it isn't a usable domain. */
  function normalizeTrusted(entry) {
    let s = String(entry || '').trim().toLowerCase();
    if (!s) return '';
    if (!/^[a-z][a-z0-9+.-]*:\/\//.test(s)) s = 'https://' + s;
    try {
      const h = new URL(s).hostname.replace(/^www\./, '').replace(/\.$/, '');
      return h.includes('.') ? h : '';
    } catch (e) { return ''; }
  }

  function isTrusted(domain, list) {
    if (!domain || !list || !list.length) return false;
    return list.some((t) => {
      t = normalizeTrusted(t);
      return t && (domain === t || domain.endsWith('.' + t));
    });
  }

  /** Where the link finally goes: unshortened target, then forwarded target, then the link itself. */
  function destinationOf(a) {
    return a.resolvedDomain || (a.embeddedTarget ? a.embeddedTarget.domain : a.domain);
  }

  /** If the user trusts the final destination, replace the warnings with a single note. */
  function applyTrust(a, list) {
    const dest = destinationOf(a);
    if (!isTrusted(dest, list)) return a;
    return { ...a, score: 0, level: 'none', trusted: true,
      reasons: [{ id: 'trusted', points: 0, text: `You marked ${dest} as a trusted site.` }] };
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

  const api = { analyze, registrableDomain, isPrivateTarget, levelFor, validateRuleUpdate, applyRuleUpdate, resetRuleUpdate, applyTrust, isTrusted, normalizeTrusted, destinationOf, SHORTENERS, suffixListInfo, _internal: { levenshtein, normalizeHomoglyphs, domainFromText, punycodeDecode, isDeceptiveLabel, isOfficial, sameOwner, unconfirmedCountryBrand, publicSuffixOf, isIcannSuffix } };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.LinkRules = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
