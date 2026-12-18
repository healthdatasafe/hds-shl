import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { acquireInstanceLock, createKeyedLock, InstanceLockHeld, LOCK_FILE } from '../src/lock.ts';
import { configFromEnv } from '../src/server.ts';

const here = path.dirname(fileURLToPath(import.meta.url));
const lockModule = path.join(here, '..', 'src', 'lock.ts');

const tmp = (): string => fs.mkdtempSync(path.join(os.tmpdir(), 'hds-shl-lock-'));

/** A second node process trying to take the lock in `dir`: resolves with its exit code and output. */
async function secondProcess (dir: string): Promise<{ code: number, out: string }> {
  const script = `const m = await import(${JSON.stringify(lockModule)}); try { await m.acquireInstanceLock(${JSON.stringify(dir)}, { waitMs: 0 }); console.log('TAKEN'); process.exit(0); } catch (e) { console.log(e instanceof m.InstanceLockHeld ? 'REFUSED' : 'ERROR ' + e.message); process.exit(3); }`;
  return await new Promise((resolve) => {
    execFile(process.execPath, ['--input-type=module', '-e', script], (err, stdout) => {
      resolve({ code: err == null ? 0 : (err as { code?: number }).code ?? 1, out: stdout.trim() });
    });
  });
}

describe('[SLCK] locks', function () {
  this.timeout(20_000);

  it('[SLCK-1] a second hds-shl process on the same lock directory is refused; after release it starts', async () => {
    const dir = tmp();
    const lock = await acquireInstanceLock(dir);
    try {
      const second = await secondProcess(dir);
      assert.equal(second.out, 'REFUSED');
      assert.equal(second.code, 3);
    } finally { lock.release(); }
    assert.equal(fs.existsSync(path.join(dir, LOCK_FILE)), false);
    assert.equal((await secondProcess(dir)).out, 'TAKEN');
  });

  it('[SLCK-2] a lock left by a dead process or by this same PID (container restart) is taken over', async () => {
    const dir = tmp();
    fs.writeFileSync(path.join(dir, LOCK_FILE), JSON.stringify({ pid: 999_999, host: os.hostname() }));
    const a = await acquireInstanceLock(dir, { isAlive: () => false });
    a.release();
    fs.writeFileSync(path.join(dir, LOCK_FILE), JSON.stringify({ pid: process.pid, host: os.hostname() }));
    const b = await acquireInstanceLock(dir);
    b.release();
  });

  it('[SLCK-3] another host: a fresh heartbeat is waited for then refused; a stale one is taken over', async () => {
    const dir = tmp();
    const file = path.join(dir, LOCK_FILE);
    fs.writeFileSync(file, JSON.stringify({ pid: 1, host: 'other-container' }));
    let t = Date.now();
    const slept: number[] = [];
    await assert.rejects(acquireInstanceLock(dir, { waitMs: 3000, now: () => t, sleep: async (ms) => { slept.push(ms); t += ms; } }), InstanceLockHeld);
    assert.deepEqual(slept, [1000, 1000, 1000]);
    const old = new Date(Date.now() - 60_000);
    fs.utimesSync(file, old, old);
    const lock = await acquireInstanceLock(dir, { waitMs: 0 });
    assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).host, os.hostname());
    lock.release();
  });

  it('[SLCK-5] the heartbeat re-reads the nonce: a file taken by another instance (same host and PID) or removed stops this one', async () => {
    const dir = tmp();
    const file = path.join(dir, LOCK_FILE);
    let lost = 0;
    const lock = await acquireInstanceLock(dir, { heartbeatMs: 20, onLost: () => { lost++; } });
    const mine = JSON.parse(fs.readFileSync(file, 'utf8')) as { nonce: string };
    assert.match(mine.nonce, /^[0-9a-f]{32}$/);
    await new Promise((resolve) => setTimeout(resolve, 60));
    assert.equal(lost, 0);
    const foreign = JSON.stringify({ pid: process.pid, host: os.hostname(), nonce: 'f'.repeat(32) });
    fs.writeFileSync(file, foreign);
    await new Promise((resolve) => setTimeout(resolve, 60));
    assert.equal(lost, 1);
    lock.release();
    assert.equal(fs.readFileSync(file, 'utf8'), foreign, 'release never removes another instance\'s file');
    fs.unlinkSync(file);
    const second = await acquireInstanceLock(dir, { heartbeatMs: 20, onLost: () => { lost++; } });
    fs.unlinkSync(file);
    await new Promise((resolve) => setTimeout(resolve, 60));
    assert.equal(lost, 2);
    second.release();
  });

  it('[SLCK-4] the per-link lock runs calls of one key in order and forgets idle keys', async () => {
    const lock = createKeyedLock();
    const order: string[] = [];
    const slow = async (tag: string, ms: number): Promise<string> => { order.push(`start ${tag}`); await new Promise((resolve) => setTimeout(resolve, ms)); order.push(`end ${tag}`); return tag; };
    const res = await Promise.all([lock.run('a', async () => await slow('1', 30)), lock.run('a', async () => await slow('2', 1)), lock.run('b', async () => await slow('3', 1))]);
    assert.deepEqual(res, ['1', '2', '3']);
    assert.ok(order.indexOf('end 1') < order.indexOf('start 2'));
    assert.ok(order.indexOf('start 3') < order.indexOf('end 1'), 'another key is not blocked');
    assert.equal(lock.size(), 0);
    await assert.rejects(lock.run('a', async () => { throw new Error('boom'); }));
    assert.equal(lock.size(), 0);
  });
});

describe('[SENV] environment', () => {
  const base = { PUBLIC_ORIGIN: 'https://demo.example.org', API_ENDPOINT_TEMPLATE: 'https://demo.example.org/{username}/', CORE_URL: 'https://demo.example.org' };

  it('[SENV-1] required values; a bad SHL_KEYS keeps the start going (keys null, a reason without key material)', () => {
    assert.throws(() => configFromEnv({}), /PUBLIC_ORIGIN, API_ENDPOINT_TEMPLATE, CORE_URL/);
    const c = configFromEnv(base);
    assert.equal(c.shl.keys, null);
    assert.match(c.keysError!, /SHL_KEYS is not set/);
    assert.equal(c.shl.publicBase, 'https://demo.example.org/adapter/shl');
    assert.equal(c.port, 4451);
    assert.equal(c.lockDir, '/var/lib/hds-shl');
    assert.equal(c.trustAdapterHeaders, false);
    assert.equal(c.shl.apiAccess, false);
    assert.equal(c.shl.canaryLink, null);
  });

  it('[SENV-2] malformed template, origin with a path, canary link are refused', () => {
    assert.throws(() => configFromEnv({ ...base, API_ENDPOINT_TEMPLATE: 'https://demo.example.org/' }), /API_ENDPOINT_TEMPLATE/);
    assert.throws(() => configFromEnv({ ...base, API_ENDPOINT_TEMPLATE: 'https://{username}.example.org' }), /API_ENDPOINT_TEMPLATE/);
    assert.throws(() => configFromEnv({ ...base, PUBLIC_ORIGIN: 'https://demo.example.org/adapter' }), /PUBLIC_ORIGIN/);
    assert.throws(() => configFromEnv({ ...base, SHL_CANARY_LINK: 'alice' }), /SHL_CANARY_LINK/);
    assert.equal(configFromEnv({ ...base, SHL_CANARY_LINK: `smoke-user/${'A'.repeat(43)}` }).shl.canaryLink, `smoke-user/${'A'.repeat(43)}`);
  });
});
