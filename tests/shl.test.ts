import assert from 'node:assert/strict';
import { locationSignature } from '../src/keys.ts';
import { createWindowLimiter, ipKey } from '../src/limit.ts';
import { ERROR_CODES, MAX_FILE_BYTES, NOT_FOUND_BODY } from '../src/shl.ts';
import { BASE, cuid, getRaw, harness, JWE, KEY_A, KEY_B, makeLink, postJson } from './helpers.ts';
import type { Harness, MadeLink } from './helpers.ts';

const manifestUrl = (h: Harness, l: MadeLink): string => `${h.url}${BASE}/${l.username}/${l.id}`;
const signedLocation = (h: Harness, l: MadeLink, name = 'ips.jwe', x = Math.floor(h.clock.t / 1000) + 600, kid = 'k1'): string =>
  `${h.url}${BASE}/${l.username}/${l.id}/f/${name}?k=${kid}&x=${x}&s=${locationSignature(h.ring.get(kid)!, l.username, l.id, name, kid, x)}`;
const stored = (h: Harness, l: MadeLink): Record<string, unknown> => h.core.accounts.get(l.username)!.events.get(l.eventId)!.content;

describe('[SHL] hds-shl routes', function () {
  this.timeout(20_000);
  let h: Harness;
  beforeEach(async () => { h = await harness(); });
  afterEach(async () => { await h.stop(); });

  describe('[SLNK] /links', () => {
    it('[SLNK-1] a personal token of the account gets a new 43-char id and its T', async () => {
      const personal = h.core.account('alice').personal;
      const r = await postJson(`${h.url}${BASE}/links`, { username: 'alice' }, { authorization: personal });
      assert.equal(r.status, 200);
      const { id, token } = r.json as { id: string, token: string };
      assert.match(id, /^[A-Za-z0-9_-]{43}$/);
      assert.match(token, /^[0-9a-f]{64}$/);
      const again = await postJson(`${h.url}${BASE}/links`, { username: 'alice' }, { authorization: personal });
      assert.notEqual((again.json as { id: string }).id, id);
    });

    it('[SLNK-2] a shared access token, another account\'s personal token or no token: 401', async () => {
      const link = await makeLink(h.core, h.ring);
      h.core.account('bob');
      for (const authorization of [link.token, h.core.account('bob').personal, 'garbage']) {
        const r = await postJson(`${h.url}${BASE}/links`, { username: 'alice' }, { authorization });
        assert.equal(r.status, 401, authorization);
      }
      assert.equal((await postJson(`${h.url}${BASE}/links`, { username: 'alice' })).status, 401);
      assert.equal((await postJson(`${h.url}${BASE}/links`, { username: 'Not A User' }, { authorization: 'x' })).status, 400);
    });

    it('[SLNK-5] a link-making app access (SHL_LINK_APPS, exactly contribute on health-links) mints links and passcodes', async () => {
      const a = h.core.account('alice');
      const app = (token: string, name: string, permissions: Array<{ streamId: string, level: string }>) => { a.accesses.push({ id: `app-${token}`, type: 'app', token, name, permissions }); return token; };
      const good = app('app-good', 'fhir-share', [{ streamId: 'health-links', level: 'contribute' }]);
      const r = await postJson(`${h.url}${BASE}/links`, { username: 'alice' }, { authorization: good });
      assert.equal(r.status, 200);
      assert.match((r.json as { id: string }).id, /^[A-Za-z0-9_-]{43}$/);
      assert.equal((await postJson(`${h.url}${BASE}/links/passcode`, { username: 'alice', passcode: '123456' }, { authorization: good })).status, 200);
      // another app id, more power, another stream, a wider level, or the same app on another account: 401
      const refused = [
        app('app-name', 'other-app', [{ streamId: 'health-links', level: 'contribute' }]),
        app('app-more', 'fhir-share', [{ streamId: 'health-links', level: 'contribute' }, { streamId: 'diary', level: 'read' }]),
        app('app-stream', 'fhir-share', [{ streamId: 'diary', level: 'contribute' }]),
        app('app-manage', 'fhir-share', [{ streamId: 'health-links', level: 'manage' }]),
        app('app-star', 'fhir-share', [{ streamId: '*', level: 'contribute' }])
      ];
      for (const authorization of refused) assert.equal((await postJson(`${h.url}${BASE}/links`, { username: 'alice' }, { authorization })).status, 401, authorization);
      h.core.account('bobby');
      assert.equal((await postJson(`${h.url}${BASE}/links`, { username: 'bobby' }, { authorization: good })).status, 401);
      // a shared access with the right permission is not an app
      a.accesses.push({ id: 'sh', type: 'shared', token: 'shared-tok', name: 'fhir-share', permissions: [{ streamId: 'health-links', level: 'contribute' }] });
      assert.equal((await postJson(`${h.url}${BASE}/links`, { username: 'alice' }, { authorization: 'shared-tok' })).status, 401);
    });

    it('[SLNK-3] /links/passcode refuses a client salt, iter, verifier or kid, and a passcode under 6 characters', async () => {
      const authorization = h.core.account('alice').personal;
      for (const extra of [{ salt: 'AAAAAAAAAAAAAAAAAAAAAA' }, { iter: 1 }, { verifier: 'x' }, { kid: 'k1' }]) {
        const r = await postJson(`${h.url}${BASE}/links/passcode`, { username: 'alice', passcode: 'abcdefgh', ...extra }, { authorization });
        assert.equal(r.status, 400, JSON.stringify(extra));
      }
      assert.equal((await postJson(`${h.url}${BASE}/links/passcode`, { username: 'alice', passcode: '12345' }, { authorization })).status, 400);
      const ok = await postJson(`${h.url}${BASE}/links/passcode`, { username: 'alice', passcode: '123456' }, { authorization });
      assert.equal(ok.status, 200);
      const rec = ok.json as Record<string, unknown>;
      assert.deepEqual(Object.keys(rec).sort(), ['iter', 'kid', 'salt', 'verifier']);
      assert.equal(rec.iter, 100_000);
      const shared = await makeLink(h.core, h.ring);
      assert.equal((await postJson(`${h.url}${BASE}/links/passcode`, { username: 'alice', passcode: '123456' }, { authorization: shared.token })).status, 401);
    });

    it('[SLNK-4] /links/api-token is the uniform 404 when SHL_API_ACCESS is off', async () => {
      const r = await postJson(`${h.url}${BASE}/links/api-token`, { token: 'x', scope: 'patient/*.rs' });
      assert.equal(r.status, 404);
      assert.equal(r.text, NOT_FOUND_BODY.toString());
    });

    it('[SLNK-5] /links/api-token with the flag on is the 0.2.0 stub: 409 core-lacks-grant', async () => {
      const on = await harness({ apiAccess: true });
      try {
        const r = await postJson(`${on.url}${BASE}/links/api-token`, { token: 'x', scope: 'patient/*.rs' });
        assert.equal(r.status, 409);
        assert.deepEqual(r.json, { error: 'core-lacks-grant' });
      } finally { await on.stop(); }
    });
  });

  describe('[SMAN] manifest and files', () => {
    it('[SMAN-1] a link without passcode: finalized manifest, location serves the JWE as application/jose, no-store', async () => {
      const link = await makeLink(h.core, h.ring);
      const r = await postJson(manifestUrl(h, link), { recipient: 'Dr Who' });
      assert.equal(r.status, 200);
      assert.equal(r.headers.get('cache-control'), 'no-store');
      assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(r.headers.get('access-control-allow-origin'), '*');
      const m = r.json as { status: string, files: Array<{ contentType: string, location: string, embedded?: string }> };
      assert.equal(m.status, 'finalized');
      assert.equal(m.files.length, 1);
      assert.equal(m.files[0]!.contentType, 'application/fhir+json');
      assert.equal(m.files[0]!.embedded, undefined);
      const f = await getRaw(m.files[0]!.location);
      assert.equal(f.status, 200);
      assert.equal(f.headers.get('content-type'), 'application/jose');
      assert.equal(f.headers.get('cache-control'), 'no-store');
      assert.equal(f.headers.get('x-content-type-options'), 'nosniff');
      assert.deepEqual(f.bytes, JWE);
    });

    it('[SMAN-9] bytes that are not a compact JWE are never served nor embedded', async () => {
      const html = Buffer.from('<html><script>alert(1)</script></html>');
      const link = await makeLink(h.core, h.ring, { files: { 'ips.jwe': html } });
      const m = (await postJson(manifestUrl(h, link), { recipient: 'r', embeddedLengthMax: 10_000 })).json as { files: Array<{ embedded?: string, location: string }> };
      assert.equal(m.files[0]!.embedded, undefined);
      const r = await getRaw(m.files[0]!.location);
      assert.equal(r.status, 404);
      assert.deepEqual(r.bytes, NOT_FOUND_BODY);
    });

    it('[SMAN-2] opened: count, time and the recipient (control characters stripped, 80 chars) written at most once a minute', async () => {
      const link = await makeLink(h.core, h.ring);
      await postJson(manifestUrl(h, link), { recipient: 'Dr\u0000 Who‮' + 'x'.repeat(200) });
      const opened = stored(h, link).opened as { count: number, lastAt: number, lastRecipient: string };
      assert.equal(opened.count, 1);
      assert.equal(opened.lastRecipient, ('Dr Who' + 'x'.repeat(200)).slice(0, 80));
      assert.equal(stored(h, link).label, 'Summary', 'the whole content is kept');
      const puts = h.core.puts;
      await postJson(manifestUrl(h, link), { recipient: 'Other' });
      assert.equal(h.core.puts, puts, 'no write within the minute');
      h.clock.t += 61_000;
      await postJson(manifestUrl(h, link), { recipient: 'Other' });
      assert.equal((stored(h, link).opened as { count: number }).count, 2);
    });

    it('[SMAN-3] contentType mapping: ips.jwe, and api.jwe only with SHL_API_ACCESS; any other attachment ignored', async () => {
      const files = Object.fromEntries([['ips.jwe', JWE], ['api.jwe', JWE], ['notes.txt', Buffer.from('x')], ['constructor', JWE], ['__proto__', JWE]]) as Record<string, Buffer>;
      const off = await makeLink(h.core, h.ring, { files });
      const mOff = (await postJson(manifestUrl(h, off), { recipient: 'r' })).json as { files: Array<{ contentType: string }> };
      assert.deepEqual(mOff.files.map((f) => f.contentType), ['application/fhir+json']);
      for (const name of ['api.jwe', 'notes.txt', 'constructor', '__proto__', 'toString']) assert.equal((await getRaw(signedLocation(h, off, name))).status, 404, name);
      const on = await harness({ apiAccess: true });
      try {
        const link = await makeLink(on.core, on.ring, { files });
        const m = (await postJson(manifestUrl(on, link), { recipient: 'r' })).json as { files: Array<{ contentType: string, location: string }> };
        assert.deepEqual(m.files.map((f) => f.contentType), ['application/fhir+json', 'application/smart-api-access']);
        assert.match(m.files[1]!.location, /\/f\/api\.jwe\?/);
        assert.equal((await getRaw(m.files[1]!.location)).status, 200);
        assert.equal((await getRaw(signedLocation(on, link, 'constructor'))).status, 404);
      } finally { await on.stop(); }
    });

    it('[SMAN-4] embedded only when the JWE fits embeddedLengthMax', async () => {
      const link = await makeLink(h.core, h.ring);
      const fits = (await postJson(manifestUrl(h, link), { recipient: 'r', embeddedLengthMax: JWE.length })).json as { files: Array<{ embedded?: string, location: string }> };
      assert.equal(fits.files[0]!.embedded, JWE.toString());
      assert.ok(fits.files[0]!.location != null);
      const short = (await postJson(manifestUrl(h, link), { recipient: 'r', embeddedLengthMax: JWE.length - 1 })).json as { files: Array<{ embedded?: string }> };
      assert.equal(short.files[0]!.embedded, undefined);
    });

    it('[SMAN-5] a JWE above 2 MB is never listed nor served, whatever its declared size', async () => {
      const big = Buffer.alloc(MAX_FILE_BYTES + 1, 0x41);
      const link = await makeLink(h.core, h.ring, { files: { 'ips.jwe': big } });
      const m = (await postJson(manifestUrl(h, link), { recipient: 'r' })).json as { files: unknown[] };
      assert.deepEqual(m.files, []);
      assert.equal((await getRaw(signedLocation(h, link))).status, 404);
      const liar = await makeLink(h.core, h.ring, { files: { 'ips.jwe': { size: 100, bytes: big } } });
      assert.equal((await getRaw(signedLocation(h, liar))).status, 404);
    });

    it('[SMAN-6] recipient missing or empty: 400', async () => {
      const link = await makeLink(h.core, h.ring);
      for (const body of [{}, { recipient: '' }, { recipient: 3 }, { recipient: '\u0000​ ‮' }, 'not json']) {
        const r = await postJson(manifestUrl(h, link), body);
        assert.equal(r.status, 400, JSON.stringify(body));
        assert.deepEqual(r.json, { error: 'recipient-required' });
      }
    });

    it('[SMAN-10] a body above 16 KB: 413 at once', async () => {
      const link = await makeLink(h.core, h.ring);
      const r = await postJson(manifestUrl(h, link), { recipient: 'x'.repeat(20_000) });
      assert.equal(r.status, 413);
    });

    it('[SMAN-7] every refusal is the same 404 body, byte for byte, never cached', async () => {
      const t = Math.floor(Date.now() / 1000);
      const ok = await makeLink(h.core, h.ring);
      const cases: Array<[string, string]> = [
        ['bad username', `${h.url}${BASE}/A_b/${ok.id}`],
        ['bad id', `${h.url}${BASE}/alice/short`],
        ['unknown account', `${h.url}${BASE}/nobody/${ok.id}`],
        ['unknown id', `${h.url}${BASE}/alice/${'B'.repeat(43)}`]
      ];
      h.core.account('elsewhere');
      h.core.wrongCore.add('elsewhere');
      cases.push(['wrong core (421)', `${h.url}${BASE}/elsewhere/${ok.id}`]);
      h.core.account('moved');
      h.core.redirect.add('moved');
      cases.push(['redirect', `${h.url}${BASE}/moved/${ok.id}`]);
      const trashed = await makeLink(h.core, h.ring, { trashed: true });
      cases.push(['trashed', manifestUrl(h, trashed)]);
      const wrongType = await makeLink(h.core, h.ring, { type: 'note/txt' });
      cases.push(['not a link record', manifestUrl(h, wrongType)]);
      const expired = await makeLink(h.core, h.ring, { exp: t - 10, accessExpires: t + 1000 });
      cases.push(['record exp past', manifestUrl(h, expired)]);
      const accessExpired = await makeLink(h.core, h.ring, { exp: t + 1000, accessExpires: t - 10 });
      cases.push(['access expired at the core', manifestUrl(h, accessExpired)]);
      const locked = await makeLink(h.core, h.ring, { passcode: 'secret-pass', left: 0 });
      cases.push(['locked', manifestUrl(h, locked)]);
      const noAccessId = await makeLink(h.core, h.ring, { recordAccessId: null });
      cases.push(['record without accessId', manifestUrl(h, noAccessId)]);
      const otherAccessId = await makeLink(h.core, h.ring, { recordAccessId: cuid() });
      cases.push(['record naming another access', manifestUrl(h, otherAccessId)]);
      const noStreams = await makeLink(h.core, h.ring, { noStreamIds: true });
      cases.push(['record without streamIds', manifestUrl(h, noStreams)]);
      const missing = await makeLink(h.core, h.ring);
      h.core.accounts.get('alice')!.events.delete(missing.eventId);
      cases.push(['record deleted', manifestUrl(h, missing)]);
      const revoked = await makeLink(h.core, h.ring);
      const acc = h.core.accounts.get('alice')!;
      acc.accesses = acc.accesses.filter((a) => a.token !== revoked.token);
      cases.push(['access deleted', manifestUrl(h, revoked)]);
      for (const [label, url] of cases) {
        const r = await postJson(url, { recipient: 'r', passcode: 'secret-pass' });
        assert.equal(r.status, 404, label);
        assert.equal(r.text, NOT_FOUND_BODY.toString(), label);
        assert.equal(r.headers.get('cache-control'), 'no-store', label);
        assert.equal(r.headers.get('content-type'), 'application/json', label);
      }
      // The access-expiry check of hds-shl itself, for a core that would still answer.
      h.core.ignoreExpiry = true;
      const r = await postJson(manifestUrl(h, accessExpired), { recipient: 'r' });
      assert.equal(r.status, 404);
      assert.equal(r.text, NOT_FOUND_BODY.toString());
      const unrouted = await getRaw(`${h.url}/elsewhere`);
      assert.equal(unrouted.status, 404);
      assert.deepEqual(unrouted.bytes, NOT_FOUND_BODY);
      assert.ok(!h.logs.some((l) => l.includes(ok.id) || l.includes('alice')), 'no link or username in the logs');
    });

    it('[SMAN-8] a link minted under an older kid still resolves after a new kid becomes current', async () => {
      await h.stop();
      h = await harness({ keys: JSON.stringify({ old: KEY_A, new: KEY_B }), currentKid: 'new' });
      const link = await makeLink(h.core, h.ring, { kid: 'old' });
      const r = await postJson(manifestUrl(h, link), { recipient: 'r' });
      assert.equal(r.status, 200);
      const loc = (r.json as { files: Array<{ location: string }> }).files[0]!.location;
      assert.match(loc, /[?&]k=new&/);
      assert.equal((await getRaw(loc)).status, 200);
    });
  });

  describe('[SPAS] passcode', () => {
    it('[SPAS-1] no passcode field: 401 with the remaining attempts, nothing written', async () => {
      const link = await makeLink(h.core, h.ring, { passcode: 'open sesame' });
      const r = await postJson(manifestUrl(h, link), { recipient: 'r' });
      assert.equal(r.status, 401);
      assert.deepEqual(r.json, { remainingAttempts: 10 });
      assert.equal(h.core.puts, 0);
      assert.equal((stored(h, link).attempts as { left: number }).left, 10);
    });

    it('[SPAS-2] a wrong passcode decrements first, then 401; the right one opens; reaching 0 locks manifest and location', async () => {
      const link = await makeLink(h.core, h.ring, { passcode: 'open sesame', left: 2 });
      const wrong = await postJson(manifestUrl(h, link), { recipient: 'r', passcode: 'open sesamf' });
      assert.equal(wrong.status, 401);
      assert.deepEqual(wrong.json, { remainingAttempts: 1 });
      assert.equal((stored(h, link).attempts as { left: number, max: number }).left, 1);
      assert.equal((stored(h, link).attempts as { left: number, max: number }).max, 10);
      const right = await postJson(manifestUrl(h, link), { recipient: 'r', passcode: 'open sesame' });
      assert.equal(right.status, 200);
      const loc = (right.json as { files: Array<{ location: string }> }).files[0]!.location;
      assert.equal((await getRaw(loc)).status, 200);
      const last = await postJson(manifestUrl(h, link), { recipient: 'r', passcode: '' });
      assert.equal(last.status, 401);
      assert.deepEqual(last.json, { remainingAttempts: 0 });
      assert.ok(h.logs.some((l) => l.startsWith('SHL_PASSCODE_LOCKOUT')));
      const after = await postJson(manifestUrl(h, link), { recipient: 'r', passcode: 'open sesame' });
      assert.equal(after.status, 404);
      assert.equal(after.text, NOT_FOUND_BODY.toString());
      assert.equal((await getRaw(loc)).status, 404, 'a location minted before the lock is refused too');
    });

    it('[SPAS-3] concurrent wrong guesses are serialised by the per-link lock: no decrement lost', async () => {
      const link = await makeLink(h.core, h.ring, { passcode: 'open sesame', left: 10 });
      h.core.putDelayMs = 30;
      const answers = await Promise.all(Array.from({ length: 5 }, async (_, i) => await postJson(manifestUrl(h, link), { recipient: 'r', passcode: `wrong-${i}` })));
      assert.deepEqual(answers.map((a) => a.status), [401, 401, 401, 401, 401]);
      assert.deepEqual(answers.map((a) => (a.json as { remainingAttempts: number }).remainingAttempts).sort(), [5, 6, 7, 8, 9]);
      assert.equal((stored(h, link).attempts as { left: number }).left, 5);
      assert.equal(h.app.state.lock.size(), 0, 'the lock table empties');
    });

    it('[SPAS-4] a decrement that cannot be written is not answered 401 (no free guess)', async () => {
      const link = await makeLink(h.core, h.ring, { passcode: 'open sesame' });
      h.core.failPut = true;
      const r = await postJson(manifestUrl(h, link), { recipient: 'r', passcode: 'nope-nope' });
      assert.equal(r.status, 503);
    });

    it('[SPAS-5] the right passcode: the opening is written on every open, before the 200; a failed write is a 503', async () => {
      const link = await makeLink(h.core, h.ring, { passcode: 'open sesame' });
      assert.equal((await postJson(manifestUrl(h, link), { recipient: 'first', passcode: 'open sesame' })).status, 200);
      assert.equal((await postJson(manifestUrl(h, link), { recipient: 'second', passcode: 'open sesame' })).status, 200);
      const opened = stored(h, link).opened as { count: number, lastRecipient: string };
      assert.equal(opened.count, 2, 'no once-a-minute throttle for a passcode link');
      assert.equal(opened.lastRecipient, 'second');
      h.core.failPut = true;
      const r = await postJson(manifestUrl(h, link), { recipient: 'third', passcode: 'open sesame' });
      assert.equal(r.status, 503);
      assert.equal((r.json as { files?: unknown }).files, undefined);
    });
  });

  describe('[SLOC] location', () => {
    it('[SLOC-1] a tampered signature, name, kid or expiry, or an expired location: 404', async () => {
      const link = await makeLink(h.core, h.ring);
      const good = signedLocation(h, link);
      assert.equal((await getRaw(good)).status, 200);
      const u = new URL(good);
      const variants: string[] = [];
      const set = (k: string, v: string): string => { const c = new URL(u); c.searchParams.set(k, v); return c.toString(); };
      variants.push(set('s', u.searchParams.get('s')!.replace(/^./, (c) => (c === 'A' ? 'B' : 'A'))));
      variants.push(set('x', String(Number(u.searchParams.get('x')) - 1)));
      variants.push(set('k', 'k2'));
      variants.push(good.replace('/f/ips.jwe', '/f/api.jwe'));
      variants.push(signedLocation(h, link, 'ips.jwe', Math.floor(h.clock.t / 1000) + 601));
      for (const v of variants) {
        const r = await getRaw(v);
        assert.equal(r.status, 404, v);
        assert.deepEqual(r.bytes, NOT_FOUND_BODY);
      }
      h.clock.t += 601_000;
      assert.equal((await getRaw(good)).status, 404, 'expired after 600 s');
    });

    it('[SLOC-2] a location re-checks the link: revoked after the manifest, 404', async () => {
      const link = await makeLink(h.core, h.ring);
      const loc = ((await postJson(manifestUrl(h, link), { recipient: 'r' })).json as { files: Array<{ location: string }> }).files[0]!.location;
      h.core.accounts.get('alice')!.events.delete(link.eventId);
      assert.equal((await getRaw(loc)).status, 404);
    });
  });

  describe('[SRAT] rate limits', () => {
    it('[SRAT-1] per client address: 429 with Retry-After past the limit', async () => {
      await h.stop();
      h = await harness({ limits: { ipPerWindow: 3 } });
      const link = await makeLink(h.core, h.ring);
      for (let i = 0; i < 3; i++) assert.equal((await postJson(manifestUrl(h, link), { recipient: 'r' })).status, 200);
      const r = await postJson(manifestUrl(h, link), { recipient: 'r' });
      assert.equal(r.status, 429);
      assert.equal(r.headers.get('retry-after'), '600');
    });

    it('[SRAT-2] per resolved link, never keyed on an unknown id', async () => {
      await h.stop();
      h = await harness({ limits: { linkPerWindow: 2 } });
      const link = await makeLink(h.core, h.ring);
      for (let i = 0; i < 20; i++) await postJson(`${h.url}${BASE}/alice/${cuid().padEnd(43, 'x')}`, { recipient: 'r' });
      assert.equal(h.app.state.linkLimiter.size(), 0);
      assert.equal((await postJson(manifestUrl(h, link), { recipient: 'r' })).status, 200);
      assert.equal((await postJson(manifestUrl(h, link), { recipient: 'r' })).status, 200);
      assert.equal((await postJson(manifestUrl(h, link), { recipient: 'r' })).status, 429);
      assert.equal(h.app.state.linkLimiter.size(), 1);
    });

    it('[SRAT-6] the file route counts a link only once its record passed every check', async () => {
      await h.stop();
      h = await harness({ limits: { linkPerWindow: 1 } });
      const link = await makeLink(h.core, h.ring);
      h.core.accounts.get('alice')!.events.delete(link.eventId);
      for (let i = 0; i < 3; i++) assert.equal((await getRaw(signedLocation(h, link))).status, 404);
      assert.equal(h.app.state.linkLimiter.size(), 0);
    });

    it('[SRAT-7] IPv6 clients are keyed by their /64', () => {
      assert.equal(ipKey('2001:db8:1:2:3:4:5:6'), '2001:db8:1:2::/64');
      assert.equal(ipKey('2001:0db8:0001:0002::9'), '2001:db8:1:2::/64');
      assert.equal(ipKey('2001:db8:1:2::9%eth0'), '2001:db8:1:2::/64');
      assert.notEqual(ipKey('2001:db8:1:3::1'), ipKey('2001:db8:1:2::1'));
      assert.equal(ipKey('::1'), '0:0:0:0::/64');
      assert.equal(ipKey('::ffff:203.0.113.5'), '203.0.113.5');
      assert.equal(ipKey('64:ff9b::203.0.113.5'), '64:ff9b:0:0::/64');
      assert.equal(ipKey('203.0.113.5'), '203.0.113.5');
      assert.equal(ipKey('not:an:ip:zz'), 'not:an:ip:zz');
      assert.equal(ipKey('1::2::3'), '1::2::3');
    });

    it('[SRAT-3] X-Forwarded-For is read only with TRUST_ADAPTER_HEADERS', async () => {
      for (const trust of [false, true]) {
        const t = await harness({ limits: { ipPerWindow: 1 }, trust });
        try {
          const link = await makeLink(t.core, t.ring);
          const a = await postJson(`${t.url}${BASE}/${link.username}/${link.id}`, { recipient: 'r' }, { 'x-forwarded-for': '203.0.113.1' });
          const b = await postJson(`${t.url}${BASE}/${link.username}/${link.id}`, { recipient: 'r' }, { 'x-forwarded-for': '203.0.113.2' });
          assert.equal(a.status, 200);
          assert.equal(b.status, trust ? 200 : 429, `trust=${trust}`);
        } finally { await t.stop(); }
      }
    });

    it('[SRAT-4] /links per account', async () => {
      await h.stop();
      h = await harness({ limits: { accountPerWindow: 2 } });
      const authorization = h.core.account('alice').personal;
      const codes: number[] = [];
      for (let i = 0; i < 3; i++) codes.push((await postJson(`${h.url}${BASE}/links`, { username: 'alice' }, { authorization })).status);
      assert.deepEqual(codes, [200, 200, 429]);
      assert.equal((await postJson(`${h.url}${BASE}/links/passcode`, { username: 'alice', passcode: '123456' }, { authorization })).status, 200, 'its own table');
    });

    it('[SRAT-5] the tables are bounded: least recently used key dropped first', () => {
      let t = 0;
      const l = createWindowLimiter({ limit: 1, windowMs: 1000, maxKeys: 3, now: () => t });
      for (const k of ['a', 'b', 'c', 'd', 'e']) assert.equal(l.take(k), 0);
      assert.equal(l.size(), 3);
      assert.equal(l.take('e'), 1);
      assert.equal(l.take('a'), 0, 'a was dropped, so it starts afresh');
      t = 1000;
      assert.equal(l.take('e'), 0, 'new window');
    });
  });

  describe('[SCOD] telemetry codes', () => {
    const manifestCall = (l: MadeLink, body: unknown): Parameters<typeof h.app.handle>[0] =>
      ({ method: 'POST', path: `/${l.username}/${l.id}`, query: new URLSearchParams(), body: JSON.stringify(body), ip: '198.51.100.7' });

    it('[SCOD-1] SHL_PASSCODE_WRONG on every wrong guess, the one reaching 0 too (beside SHL_PASSCODE_LOCKOUT); none for a missing or right passcode', async () => {
      const link = await makeLink(h.core, h.ring, { passcode: 'open sesame', left: 2 });
      const missing = await h.app.handle(manifestCall(link, { recipient: 'r' }));
      assert.equal(missing.status, 401);
      assert.ok(!missing.errors.includes('SHL_PASSCODE_WRONG'));
      const first = await h.app.handle(manifestCall(link, { recipient: 'r', passcode: 'nope-nope' }));
      assert.equal(first.status, 401);
      assert.deepEqual(first.errors, ['UNAUTHORIZED', 'SHL_PASSCODE_WRONG']);
      const right = await h.app.handle(manifestCall(link, { recipient: 'r', passcode: 'open sesame' }));
      assert.equal(right.status, 200);
      assert.deepEqual(right.errors, []);
      const last = await h.app.handle(manifestCall(link, { recipient: 'r', passcode: 'nope-again' }));
      assert.equal(last.status, 401);
      assert.deepEqual(last.errors, ['UNAUTHORIZED', 'SHL_PASSCODE_WRONG', 'SHL_PASSCODE_LOCKOUT']);
      assert.ok(!h.logs.some((l) => l.startsWith('SHL_PASSCODE_WRONG')), 'a counter, not a log line per guess');
    });

    it('[SCOD-2] SHL_RATE_LIMITED on every 429 (client address, link, account), route pattern only', async () => {
      await h.stop();
      h = await harness({ limits: { ipPerWindow: 1, linkPerWindow: 1, accountPerWindow: 1 } });
      const link = await makeLink(h.core, h.ring);
      assert.equal((await h.app.handle(manifestCall(link, { recipient: 'r' }))).status, 200);
      const byIp = await h.app.handle(manifestCall(link, { recipient: 'r' }));
      assert.equal(byIp.status, 429);
      assert.deepEqual(byIp.errors, ['SHL_RATE_LIMITED']);
      assert.equal(byIp.route, 'POST /:username/:id');
      const byLink = await h.app.handle({ ...manifestCall(link, { recipient: 'r' }), ip: '198.51.100.8' });
      assert.equal(byLink.status, 429);
      assert.deepEqual(byLink.errors, ['SHL_RATE_LIMITED']);
      const authorization = h.core.account('alice').personal;
      const links = { method: 'POST', path: '/links', query: new URLSearchParams(), body: JSON.stringify({ username: 'alice' }), authorization };
      assert.equal((await h.app.handle({ ...links, ip: '198.51.100.9' })).status, 200);
      const byAccount = await h.app.handle({ ...links, ip: '198.51.100.10' });
      assert.equal(byAccount.status, 429);
      assert.deepEqual(byAccount.errors, ['SHL_RATE_LIMITED']);
      assert.equal(byAccount.route, 'POST /links');
    });

    it('[SCOD-3] the allow-list carries both codes and no longer the bare RATE_LIMITED', () => {
      assert.ok(ERROR_CODES.includes('SHL_PASSCODE_WRONG'));
      assert.ok(ERROR_CODES.includes('SHL_RATE_LIMITED'));
      assert.ok(!(ERROR_CODES as readonly string[]).includes('RATE_LIMITED'));
    });
  });

  describe('[SHEA] health and canary', () => {
    it('[SHEA-1] /health: 200 with keys and a core, 503 without keys, 503 with the core down', async () => {
      const ok = await getRaw(`${h.url}/health`);
      assert.equal(ok.status, 200);
      assert.equal((await getRaw(`${h.url}${BASE}/health`)).status, 200);
      h.core.down = true;
      assert.equal((await getRaw(`${h.url}/health`)).status, 503);
      const nokeys = await harness({ keys: null });
      try {
        const r = await getRaw(`${nokeys.url}/health`);
        assert.equal(r.status, 503);
        assert.equal(JSON.parse(r.bytes.toString()).keys, 'invalid');
        const link = await makeLink(nokeys.core, nokeys.ring);
        assert.equal((await postJson(`${nokeys.url}${BASE}/${link.username}/${link.id}`, { recipient: 'r' })).status, 503);
      } finally { await nokeys.stop(); }
    });

    it('[SHEA-2] /health/canary: 404 unset; 200 ok; 503 when the record is gone or the canary has a passcode; nothing written', async () => {
      const unset = await getRaw(`${h.url}/health/canary`);
      assert.equal(unset.status, 404);
      assert.deepEqual(unset.bytes, NOT_FOUND_BODY);
      let made: { username: string, id: string, eventId: string } | null = null;
      const c = await harness({ canaryLink: async (core, ring) => { made = await makeLink(core, ring, { username: 'smoke' }); return `${made.username}/${made.id}`; } });
      try {
        const ok = await getRaw(`${c.url}${BASE}/health/canary`);
        assert.equal(ok.status, 200);
        assert.deepEqual(JSON.parse(ok.bytes.toString()), { canary: 'ok' });
        assert.equal(ok.headers.get('cache-control'), 'no-store');
        assert.equal(c.core.puts, 0);
        assert.equal(c.core.accounts.get('smoke')!.events.get(made!.eventId)!.content.opened, undefined);
        c.core.accounts.get('smoke')!.events.delete(made!.eventId);
        const fail = await getRaw(`${c.url}/health/canary`);
        assert.equal(fail.status, 503);
        assert.deepEqual(JSON.parse(fail.bytes.toString()), { canary: 'fail' });
        assert.ok(c.logs.some((l) => l.startsWith('SHL_CANARY_FAILED')));
      } finally { await c.stop(); }
      const cached = await harness({ checkTtlMs: 60_000, canaryLink: async () => `smoke/${'C'.repeat(43)}` });
      try {
        for (let i = 0; i < 3; i++) assert.equal((await getRaw(`${cached.url}/health/canary`)).status, 503);
        assert.equal(cached.logs.filter((l) => l.startsWith('SHL_CANARY_FAILED')).length, 1, 'logged once per cache period');
      } finally { await cached.stop(); }
      const p = await harness({ canaryLink: async (core, ring) => { const l = await makeLink(core, ring, { username: 'smoke', passcode: 'abcdefgh' }); return `${l.username}/${l.id}`; } });
      try {
        assert.equal((await getRaw(`${p.url}/health/canary`)).status, 503);
        assert.equal(p.core.puts, 0);
      } finally { await p.stop(); }
    });

    it('[SHEA-3] /manifest.json and /status', async () => {
      const m = JSON.parse((await getRaw(`${h.url}${BASE}/manifest.json`)).bytes.toString());
      assert.equal(m.type, 'shl');
      assert.equal(m.name, 'hds-shl');
      assert.equal(m.platformBase, `${h.url}${BASE}/`);
      assert.equal(JSON.parse((await getRaw(`${h.url}/status`)).bytes.toString()).status, 'ok');
    });
  });
});
