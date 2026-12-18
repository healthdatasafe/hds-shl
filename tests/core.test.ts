import assert from 'node:assert/strict';
import { createCoreClient, fetchFailureKind } from '../src/core.ts';

const failing = (code: string): typeof fetch => (async () => { throw new TypeError('fetch failed', { cause: Object.assign(new Error(code), { code }) }); }) as unknown as typeof fetch;

describe('[SCOR] core client', () => {
  it('[SCOR-1] an account host that does not exist (ENOTFOUND) is a refusal; EAI_AGAIN, timeouts, resets are unreachable', async () => {
    const nx = createCoreClient({ fetchImpl: failing('ENOTFOUND') });
    assert.equal((await nx.accessInfo('https://nobody.example.invalid/', 't')).kind, 'refused');
    assert.equal((await nx.getEvent('https://nobody.example.invalid/', 't', 'c' + 'a'.repeat(24))).kind, 'refused');
    assert.equal((await nx.getAttachment('https://nobody.example.invalid/', 't', 'c' + 'a'.repeat(24), 'f1', 10)).kind, 'refused');
    assert.equal((await nx.serviceInfo('https://core.example.invalid')).kind, 'unreachable', 'a platform call is never a refusal');
    for (const code of ['EAI_AGAIN', 'ECONNREFUSED', 'ECONNRESET', 'UND_ERR_CONNECT_TIMEOUT']) {
      assert.equal((await createCoreClient({ fetchImpl: failing(code) }).accessInfo('https://a.example/', 't')).kind, 'unreachable', code);
    }
    assert.equal(fetchFailureKind(new DOMException('timeout', 'TimeoutError'), true), 'unreachable');
    assert.equal(fetchFailureKind(null, true), 'unreachable');
  });
});
