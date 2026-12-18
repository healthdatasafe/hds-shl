import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { checkPasscode, INFO_LOCATION, INFO_PASSCODE, INFO_TOKEN, KeysError, linkToken, locationSignature, mintPasscode, parseKeys, PASSCODE_ITER } from '../src/keys.ts';
import { KEY_A, KEY_B } from './helpers.ts';

/** RFC 5869 by hand (empty salt = 32 zero bytes, one block): an independent check of the HKDF call. */
function hkdf32 (ikm: Buffer, info: string): Buffer {
  const prk = createHmac('sha256', Buffer.alloc(32)).update(ikm).digest();
  return createHmac('sha256', prk).update(Buffer.concat([Buffer.from(info), Buffer.from([1])])).digest();
}

describe('[SKEY] keys', () => {
  it('[SKEY-1] subkeys are HKDF-SHA256 of the kid secret, one per info string, all different', () => {
    const ring = parseKeys(JSON.stringify({ k1: KEY_A }), undefined);
    const sub = ring.get('k1')!;
    const ikm = Buffer.from(KEY_A, 'base64url');
    assert.deepEqual(sub.tok, hkdf32(ikm, INFO_TOKEN));
    assert.deepEqual(sub.loc, hkdf32(ikm, INFO_LOCATION));
    assert.deepEqual(sub.pass, hkdf32(ikm, INFO_PASSCODE));
    assert.notDeepEqual(sub.tok, sub.loc);
    assert.notDeepEqual(sub.loc, sub.pass);
  });

  it('[SKEY-2] T is a fixed vector: 64 lowercase hex, stable, bound to username and id', () => {
    const sub = parseKeys(JSON.stringify({ k1: KEY_A }), undefined).get('k1')!;
    const id = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
    const t = linkToken(sub, 'alice', id);
    assert.equal(t, createHmac('sha256', hkdf32(Buffer.from(KEY_A, 'base64url'), INFO_TOKEN)).update(`alice|${id}`).digest('hex'));
    assert.equal(t, VECTOR_T);
    assert.match(t, /^[0-9a-f]{64}$/);
    assert.equal(linkToken(sub, 'alice', id), t);
    assert.notEqual(linkToken(sub, 'alicf', id), t);
    assert.notEqual(linkToken(parseKeys(JSON.stringify({ k2: KEY_B }), undefined).get('k2')!, 'alice', id), t);
  });

  it('[SKEY-3] the location signature covers username, id, name, kid and expiry', () => {
    const sub = parseKeys(JSON.stringify({ k1: KEY_A }), undefined).get('k1')!;
    const s = locationSignature(sub, 'alice', 'id', 'ips.jwe', 'k1', 100);
    assert.equal(s, VECTOR_S);
    for (const other of [
      locationSignature(sub, 'alicf', 'id', 'ips.jwe', 'k1', 100), locationSignature(sub, 'alice', 'ie', 'ips.jwe', 'k1', 100),
      locationSignature(sub, 'alice', 'id', 'api.jwe', 'k1', 100), locationSignature(sub, 'alice', 'id', 'ips.jwe', 'k2', 100),
      locationSignature(sub, 'alice', 'id', 'ips.jwe', 'k1', 101)
    ]) assert.notEqual(other, s);
  });

  it('[SKEY-4] SHL_KEYS: current kid first, required with several kids, malformed refused without echoing a key', () => {
    const ring = parseKeys(JSON.stringify({ old: KEY_A, new: KEY_B }), 'new');
    assert.deepEqual(ring.kids, ['new', 'old']);
    assert.throws(() => parseKeys(JSON.stringify({ old: KEY_A, new: KEY_B }), undefined), KeysError);
    assert.throws(() => parseKeys(JSON.stringify({ k1: KEY_A }), 'k2'), KeysError);
    for (const bad of [undefined, '', 'nope', '[]', '{}', JSON.stringify({ k1: 'short' }), JSON.stringify({ 'k 1': KEY_A }), JSON.stringify({ k1: KEY_A + 'A' })]) {
      assert.throws(() => parseKeys(bad, undefined), (e: unknown) => e instanceof KeysError && !e.message.includes(KEY_A));
    }
  });

  it('[SKEY-5] a minted passcode verifies under its kid and salt; another passcode or a dropped kid does not', async () => {
    const ring = parseKeys(JSON.stringify({ k1: KEY_A }), undefined);
    const rec = await mintPasscode(ring, 'correct horse');
    assert.equal(rec.kid, 'k1');
    assert.equal(rec.iter, PASSCODE_ITER);
    assert.equal(Buffer.from(rec.salt, 'base64url').length, 16);
    assert.equal(await checkPasscode(ring, rec, 'correct horse'), true);
    assert.equal(await checkPasscode(ring, rec, 'correct horsf'), false);
    assert.equal(await checkPasscode(parseKeys(JSON.stringify({ k2: KEY_B }), undefined), rec, 'correct horse'), false);
    const again = await mintPasscode(ring, 'correct horse');
    assert.notEqual(again.salt, rec.salt);
  });
});

/** Fixed vectors: a change here means every live link of every core dies. */
const VECTOR_T = '4ef95e799dce5c2416356e921b92617d6fd03a6d976eabe25e099ded200502bb';
const VECTOR_S = 'R2nQz8VtbELAnDIivUTeY7UCCC7X5xDFEegOo230rFU';
