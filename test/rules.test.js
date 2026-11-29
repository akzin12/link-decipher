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
