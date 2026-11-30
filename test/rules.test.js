// Run: node --test test/
const test = require('node:test');
const assert = require('node:assert');
const R = require('../src/rules.js');

const lvl = (u, t) => R.analyze(u, t).level;
const has = (u, id, t) => R.analyze(u, t).reasons.some((r) => r.id === id);

test('official sites are clean', () => {
  for (const u of ['https://www.paypal.com/signin', 'https://accounts.google.com/signin', 'https://en.wikipedia.org/wiki/URL', 'https://my.uic.edu/']) {
    assert.strictEqual(lvl(u), 'none', u);
  }
});
test('@ trick', () => assert.ok(has('https://www.paypal.com@evil.cc/', 'userinfo')));
test('IP host', () => assert.ok(has('http://185.1.2.3/login', 'ip-host')));
test('punycode', () => assert.ok(has('https://xn--pple-43d.com/', 'punycode')));
test('typosquats', () => {
  for (const u of ['https://paypa1.com/', 'https://arnazon-orders.com/', 'https://netfl1x-billing.com/', 'https://steamcommunlty.com/']) {
    assert.ok(has(u, 'typosquat'), u);
  }
});
test('brand in subdomain', () => assert.ok(has('https://paypal.com.secure-login.xyz/', 'brand-in-host')));
test('text/href mismatch', () => {
  assert.ok(has('https://evil.top/', 'text-mismatch', 'https://www.chase.com'));
  assert.ok(!has('https://www.chase.com/x', 'text-mismatch', 'www.chase.com'));
  assert.ok(!has('https://example.com/report.pdf', 'text-mismatch', 'report.pdf'));
});
test('embedded redirect is followed', () => {
  const a = R.analyze('https://www.google.com/url?q=https%3A%2F%2Fwallet-recover.top%2Fverify');
  assert.strictEqual(a.embeddedTarget.domain, 'wallet-recover.top');
  assert.ok(a.score >= 3);
});
test('benign tracker stays clean', () => assert.strictEqual(lvl('https://www.google.com/url?q=https://www.uic.edu/'), 'none'));
test('data: and exe', () => {
  assert.strictEqual(lvl('data:text/html,hi'), 'danger');
  assert.ok(has('https://x.shop/a.pdf.exe', 'download-exe'));
});
test('private target guard', () => {
  for (const u of ['http://127.0.0.1/', 'http://10.0.0.1/', 'http://192.168.1.1/', 'http://localhost:3000/', 'http://[::1]/', 'http://intranet/', 'http://169.254.169.254/latest/meta-data']) {
    assert.ok(R.isPrivateTarget(u), u);
  }
  for (const u of ['https://bit.ly/x', 'https://10.example.com/']) assert.ok(!R.isPrivateTarget(u), u);
});

// ---- false-positive fixes
test('brand country sites: not flagged as impersonation, but can\'t be confirmed', () => {
  for (const u of ['https://www.amazon.fr/', 'https://www.amazon.co.jp/', 'https://mail.google.co.jp/', 'https://www.paypal.de/', 'https://www.amazon.com.br/', 'https://chase.pl/login']) {
    const a = R.analyze(u);
    assert.strictEqual(a.level, 'caution', u);
    assert.deepStrictEqual(a.reasons.map((r) => r.id), ['country-domain'], u);
  }
  assert.match(R.analyze('https://chase.pl/login').reasons[0].text, /can't confirm that chase\.pl belongs to Chase.*\(\.pl\)/);
});
test('country domains on the brand\'s own list need no note', () => {
  for (const u of ['https://www.amazon.co.uk/', 'https://www.amazon.de/', 'https://www.dhl.de/']) assert.strictEqual(lvl(u), 'none', u);
});
test('anything between the brand and the country ending is flagged', () => {
  for (const u of ['https://amazon-login.de/', 'https://amazon.secure.de/', 'https://amazon.com.evil.fr/', 'https://www.amazon.co.xyz/']) {
    assert.ok(has(u, 'brand-in-host'), u);
  }
});
test('vanity and abused ccTLDs are not treated as country sites', () => {
  for (const u of ['https://amazon.co/', 'https://amazon.io/', 'https://amazon.tk/']) assert.ok(lvl(u) !== 'none', u);
});
test('ordinary words are not look-alikes', () => {
  for (const u of ['https://www.finance.com/', 'https://cloud.com/', 'https://my-cloud-backup.com/', 'https://twister.com/']) {
    assert.ok(!has(u, 'typosquat'), u);
  }
});
test('one-letter typos are still caught', () => {
  for (const u of ['https://paypall.com/', 'https://binanse.com/', 'https://goggle.com/']) assert.ok(has(u, 'typosquat'), u);
});
test('brand-owned domains', () => {
  for (const u of ['https://www.githubstatus.com/', 'https://googleblog.com/']) assert.strictEqual(lvl(u), 'none', u);
});
test('same company is not a text mismatch', () => {
  assert.ok(!has('https://x.com/a', 'text-mismatch', 'twitter.com/a'));
  assert.ok(!has('https://www.amazon.co.uk/', 'text-mismatch', 'amazon.com'));
  assert.ok(has('https://evil.top/', 'text-mismatch', 'amazon.de'));
});
test('international domains: only mixed alphabets are flagged', () => {
  assert.strictEqual(R._internal.punycodeDecode('bcher-kva'), 'bücher');
  for (const u of ['https://xn--bcher-kva.ch/', 'https://xn--d1acpjx3f.xn--p1ai/']) assert.ok(!has(u, 'punycode'), u); // bücher.ch, яндекс.рф
  assert.ok(has('https://xn--pple-43d.com/', 'punycode'));      // Cyrillic а + Latin pple
  assert.ok(has('https://xn--80ak6aa92e.com/', 'punycode'));    // all-Cyrillic "аррӏе"
  assert.ok(has('https://xn--80ak6aa92e.com/', 'typosquat'));   // ...and it reads as "apple"
});

// ---- user trust list
test('trusted entries are normalized', () => {
  assert.strictEqual(R.normalizeTrusted(' https://www.Example.com/path '), 'example.com');
  assert.strictEqual(R.normalizeTrusted('intranet'), '');
  assert.strictEqual(R.normalizeTrusted(''), '');
});
test('trusting a site clears its warnings, subdomains included', () => {
  const a = R.applyTrust(R.analyze('https://login.my-company-portal.xyz/verify'), ['my-company-portal.xyz']);
  assert.strictEqual(a.level, 'none');
  assert.ok(a.trusted);
  assert.deepStrictEqual(a.reasons.map((r) => r.id), ['trusted']);
});
test('trust does not leak to look-alike or parent domains', () => {
  assert.ok(!R.isTrusted('notexample.com', ['example.com']));
  assert.ok(!R.isTrusted('example.com.evil.top', ['example.com']));
  assert.ok(!R.isTrusted('example.com', ['sub.example.com']));
});
test('trust follows the final destination of a redirect', () => {
  const url = 'https://www.google.com/url?q=https%3A%2F%2Fwallet-recover.top%2Fverify';
  assert.ok(!R.applyTrust(R.analyze(url), ['google.com']).trusted);   // trusting the redirector is not enough
  assert.ok(R.applyTrust(R.analyze(url), ['wallet-recover.top']).trusted);
});

// ---- javascript: links
test('javascript: placeholders and plain function calls are not warnings', () => {
  for (const u of ['javascript:void(0)', 'javascript:void(0);', 'javascript:;', 'javascript:', 'javascript:showMenu(3)', 'javascript:history.back()']) {
    const a = R.analyze(u);
    assert.strictEqual(a.score, 0, u);
    assert.strictEqual(a.skipped, 'page-script', u);
  }
});
test('javascript: that opens another site is analyzed like a link', () => {
  const a = R.analyze("javascript:window.open('https://paypa1.com/login')");
  assert.strictEqual(a.embeddedTarget.domain, 'paypa1.com');
  assert.ok(a.reasons.some((r) => r.id === 'js-navigates'));
  assert.strictEqual(a.level, 'danger');
  assert.strictEqual(R.analyze("javascript:location.href='https://en.wikipedia.org/'").level, 'caution');
});
test('obfuscated javascript: is flagged', () => {
  assert.ok(has("javascript:eval(atob('d2luZG93Lm9wZW4oKQ=='))", 'js-obfuscated'));
  assert.ok(has('javascript:%5Cx77indow.open()', 'js-obfuscated'));
});

// ---- downloadable rule updates
const UPDATE = { format: 1, version: '2026-11-29.1', add: {
  brands: { spotify: ['spotify.com'] }, shorteners: ['sho.rt'], suspiciousTlds: ['zzz'],
  freeHosting: ['myhost.app'], credentialWords: ['passcode'],
  knownPhishing: ['fresh-phish-page.com', 'evil.vercel.app', 'github.io', 'sites.google.com', 'accounts.paypal.com'],
} };
test('rule update: rejects malformed files without changing anything', () => {
  for (const bad of [null, [], { format: 2, version: '1' }, { format: 1 }, { format: 1, version: 'x y' },
    { format: 1, version: '1', add: { brands: { 'b!': ['x.com'] } } }, { format: 1, version: '1', add: { shorteners: ['not a domain'] } },
    { format: 1, version: '1', add: { knownPhishing: 'evil.com' } }]) {
    assert.strictEqual(R.validateRuleUpdate(bad).ok, false, JSON.stringify(bad));
    assert.strictEqual(R.applyRuleUpdate(bad).ok, false);
  }
  assert.strictEqual(lvl('https://spotify-login.com/'), 'none'); // nothing was applied
});
test('rule update: adds brands, lists and reported phishing hosts', () => {
  const v = R.applyRuleUpdate(UPDATE);
  assert.ok(v.ok);
  assert.ok(has('https://spotify-login.com/', 'brand-in-host'));
  assert.strictEqual(lvl('https://open.spotify.com/'), 'none');
  assert.ok(R.analyze('https://sho.rt/abc').isShortener);
  assert.ok(has('https://shop.example.zzz/', 'tld'));
  assert.ok(has('https://x.myhost.app/', 'free-hosting'));
  assert.ok(has('https://fresh-phish-page.com/', 'known-phishing'));
  assert.ok(has('https://evil.vercel.app/login', 'known-phishing'));
  assert.ok(!has('https://other.vercel.app/', 'known-phishing'));
  R.resetRuleUpdate();
});
test('rule update: never lists shared platforms or brand sites as phishing', () => {
  const v = R.validateRuleUpdate(UPDATE);
  assert.deepStrictEqual(v.clean.add.knownPhishing, ['fresh-phish-page.com', 'evil.vercel.app']);
});
test('rule update: reset goes back to built-in rules, re-apply does not stack', () => {
  R.applyRuleUpdate(UPDATE);
  R.applyRuleUpdate({ format: 1, version: '2', add: { shorteners: ['other.ly'] } });
  assert.ok(!R.analyze('https://sho.rt/a').isShortener); // previous update replaced, not stacked
  assert.ok(R.analyze('https://other.ly/a').isShortener);
  R.resetRuleUpdate();
  assert.ok(!R.analyze('https://other.ly/a').isShortener);
  assert.ok(R.analyze('https://bit.ly/a').isShortener);       // built-ins intact
  assert.ok(!has('https://fresh-phish-page.com/', 'known-phishing'));
});
test('published rules file is valid', () => {
  const f = JSON.parse(require('fs').readFileSync(require('path').join(__dirname, '../rules/rules-update.json'), 'utf8'));
  assert.ok(R.validateRuleUpdate(f).ok);
});

// ---- free hosting
test('free hosting alone is a Suspicious warning, github.io included', () => {
  for (const u of ['https://someone.github.io/', 'https://account-page.pages.dev/', 'https://site.netlify.app/', 'https://x.duckdns.org/', 'https://gateway.pinata.cloud/ipfs/abc']) {
    const a = R.analyze(u);
    assert.strictEqual(a.level, 'suspicious', u);
    assert.match(a.reasons.find((r) => r.id === 'free-hosting').text, /anyone can publish a page\. Don't enter passwords unless you know who runs it\./, u);
  }
});
test('free hosting adds up with other signs', () => {
  assert.strictEqual(R.analyze('https://login-portal.github.io/verify').score, 5);      // + login words
  assert.strictEqual(lvl('https://microsoft-docs-share.netlify.app/'), 'danger');    // + brand name
});

// ---- Public Suffix List (what one "site" is)
test('site names follow the Public Suffix List', () => {
  const cases = {
    'login.paypal.co.uk': 'paypal.co.uk', 'shop.example.com.co': 'example.com.co', 'alice.github.io': 'alice.github.io',
    'github.io': 'github.io', 'bucket.s3.amazonaws.com': 'bucket.s3.amazonaws.com', 'a.b.foo.bar.ck': 'foo.bar.ck',
    'www.ck': 'www.ck', 'city.kawasaki.jp': 'city.kawasaki.jp', 'x.y.kawasaki.jp': 'x.y.kawasaki.jp', 'www.example.com': 'example.com',
  };
  for (const [host, site] of Object.entries(cases)) assert.strictEqual(R.registrableDomain(host), site, host);
  assert.ok(R.suffixListInfo().bundled && R.suffixListInfo().rules > 5000);
});
test('a subdomain rented on a brand\'s platform is not the brand', () => {
  assert.ok(!R._internal.isOfficial('github', 'alice.github.io'));
  assert.ok(!R._internal.isOfficial('amazon', 'bucket.s3.amazonaws.com'));
  assert.ok(R._internal.isOfficial('github', 'github.com'));
});
test('company-run endings are not country endings', () => {
  assert.ok(has('https://amazon.com.de/', 'brand-in-host'));   // com.de: anyone can rent amazon.com.de
  assert.ok(has('https://paypal.com.co/', 'brand-in-host'));
  assert.ok(has('https://www.amazon.co.jp/', 'country-domain')); // co.jp: the registry's ending
});
test('Google file hosting is free hosting; real Google APIs are not flagged', () => {
  assert.strictEqual(lvl('https://storage.googleapis.com/evil/login.html'), 'danger');
  assert.ok(has('https://firebasestorage.googleapis.com/v0/b/x/o/page.html', 'free-hosting'));
  assert.strictEqual(lvl('https://fonts.googleapis.com/css2?family=Inter'), 'none');
  assert.strictEqual(lvl('https://maps.googleapis.com/maps/api/js'), 'none');
});

// ---- updating the Public Suffix List with a rule update
const BUNDLED_PSL = require('../src/psl.js');
const withExtraSuffix = () => {
  const p = JSON.parse(JSON.stringify(BUNDLED_PSL));
  p.version = '2099-01-01';
  p.private.rules.push('new-host.example');
  return p;
};
test('rule update: a newer suffix list replaces the bundled one, reset restores it', () => {
  assert.strictEqual(R.registrableDomain('a.b.new-host.example'), 'new-host.example');
  const v = R.applyRuleUpdate({ format: 1, version: 'psl-test', psl: withExtraSuffix() });
  assert.ok(v.ok, v.error);
  assert.ok(v.counts.suffixes > 5000);
  assert.strictEqual(R.registrableDomain('a.b.new-host.example'), 'b.new-host.example');
  assert.strictEqual(R.suffixListInfo().version, '2099-01-01');
  R.resetRuleUpdate();
  assert.strictEqual(R.registrableDomain('a.b.new-host.example'), 'new-host.example');
  assert.strictEqual(R.suffixListInfo().version, BUNDLED_PSL.version);
});
test('rule update: incomplete or broken suffix lists are rejected', () => {
  const tiny = { icann: { rules: ['com', 'net', 'org', 'co.uk'] }, private: { rules: ['github.io'] } };
  const noCom = withExtraSuffix(); noCom.icann.rules = noCom.icann.rules.filter((r) => r !== 'com');
  const bad = withExtraSuffix(); bad.private.rules.push('not a suffix!');
  for (const psl of [tiny, noCom, bad, 'oops', []]) {
    const v = R.applyRuleUpdate({ format: 1, version: 'psl-bad', psl });
    assert.strictEqual(v.ok, false, JSON.stringify(psl).slice(0, 40));
  }
  assert.strictEqual(R.registrableDomain('login.paypal.co.uk'), 'paypal.co.uk'); // still the bundled list
});
test('published rules file carries a valid suffix list', () => {
  const f = JSON.parse(require('fs').readFileSync(require('path').join(__dirname, '../rules/rules-update.json'), 'utf8'));
  const v = R.validateRuleUpdate(f);
  assert.ok(v.ok && v.counts.suffixes > 5000);
});
