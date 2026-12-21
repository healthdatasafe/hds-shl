/**
 * Offline test kit: a fake Pryv core (the few routes hds-shl calls) and an hds-shl instance served on a local port.
 */
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { randomBytes } from 'node:crypto';
import { createCoreClient } from '../src/core.ts';
import { linkToken, parseKeys, PASSCODE_ITER, passcodeVerifier } from '../src/keys.ts';
import type { KeyRing } from '../src/keys.ts';
import { createShl, RECORD_STREAM, RECORD_TYPE } from '../src/shl.ts';
import type { Limits, ShlApp } from '../src/shl.ts';
import { createListener } from '../src/server.ts';

export const KEY_A = Buffer.alloc(32, 1).toString('base64url');
export const KEY_B = Buffer.alloc(32, 2).toString('base64url');
export const SHL_KEYS = JSON.stringify({ k1: KEY_A });
export const BASE = '/adapter/shl';

export const listen = async (s: http.Server): Promise<string> => await new Promise<string>((resolve) => {
  s.listen(0, '127.0.0.1', () => { resolve(`http://127.0.0.1:${(s.address() as AddressInfo).port}`); });
});

export const close = async (s: http.Server): Promise<void> => await new Promise<void>((resolve) => { s.closeAllConnections(); s.close(() => resolve()); });

interface FakeAccess {
  id: string;
  type: string;
  token: string;
  name?: string;
  permissions?: Array<{ streamId: string, level: string }>;
  expires?: number | null;
  clientData?: unknown;
}

interface FakeAttachment { id: string, fileName: string, type: string, size: number }

export interface FakeEvent {
  id: string;
  type: string;
  streamIds: string[];
  trashed?: boolean;
  content: Record<string, unknown>;
  attachments: FakeAttachment[];
}

interface FakeAccount {
  personal: string;
  accesses: FakeAccess[];
  events: Map<string, FakeEvent>;
  files: Map<string, Buffer>;
}

export const cuid = (): string => 'c' + Array.from(randomBytes(24), (b) => 'abcdefghijklmnopqrstuvwxyz0123456789'[b % 36]).join('');

export class FakeCore {
  accounts = new Map<string, FakeAccount>();
  server: http.Server;
  origin = '';
  /** Usernames answered 421 (another core), 302 (a redirect). */
  wrongCore = new Set<string>();
  redirect = new Set<string>();
  down = false;
  /** access-info answers even for an expired access (to test hds-shl's own check). */
  ignoreExpiry = false;
  putDelayMs = 0;
  failPut = false;
  /** A file served with more bytes than its attachment size says. */
  oversizeBytes: Buffer | null = null;
  puts = 0;
  accessInfoCalls = 0;

  constructor () {
    this.server = http.createServer((req, res) => { this.route(req, res); });
  }

  async start (): Promise<void> { this.origin = await listen(this.server); }
  async stop (): Promise<void> { await close(this.server); }
  get template (): string { return `${this.origin}/{username}/`; }

  account (username: string): FakeAccount {
    let a = this.accounts.get(username);
    if (a == null) {
      a = { personal: 'personal-' + username + '-' + randomBytes(8).toString('hex'), accesses: [], events: new Map(), files: new Map() };
      this.accounts.set(username, a);
    }
    return a;
  }

  private send (res: http.ServerResponse, status: number, body: unknown): void {
    res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
  }

  private route (req: http.IncomingMessage, res: http.ServerResponse): void {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => { this.serve(req, res, Buffer.concat(chunks).toString('utf8')).catch(() => res.destroy()); });
  }

  private async serve (req: http.IncomingMessage, res: http.ServerResponse, body: string): Promise<void> {
    const url = new URL(req.url ?? '/', 'http://core');
    if (url.pathname === '/service/info') { this.send(res, this.down ? 503 : 200, { api: this.template }); return; }
    const [, username, ...rest] = url.pathname.split('/');
    if (username == null) { this.send(res, 404, {}); return; }
    if (this.wrongCore.has(username)) { this.send(res, 421, { error: { id: 'wrong-core' } }); return; }
    if (this.redirect.has(username)) { res.writeHead(302, { location: 'http://elsewhere.invalid/' }).end(); return; }
    const account = this.accounts.get(username);
    if (account == null) { this.send(res, 404, { error: { id: 'unknown-resource' } }); return; }
    const token = req.headers.authorization ?? '';
    const now = Date.now() / 1000;
    let access: { id: string, type: string, name?: string, permissions?: unknown, expires?: number | null, clientData?: unknown } | null = null;
    if (token === account.personal) access = { id: 'personal', type: 'personal' };
    else {
      const a = account.accesses.find((x) => x.token === token);
      if (a == null) { this.send(res, 403, { error: { id: 'invalid-access-token' } }); return; }
      if (!this.ignoreExpiry && a.expires != null && a.expires <= now) { this.send(res, 403, { error: { id: 'forbidden' } }); return; }
      access = a;
    }
    const path = rest.join('/');
    if (req.method === 'GET' && path === 'access-info') {
      this.accessInfoCalls++;
      this.send(res, 200, { id: access.id, type: access.type, ...(access.name != null ? { name: access.name } : {}), expires: access.expires ?? null, clientData: access.clientData ?? null, user: { username }, permissions: [{ streamId: ':_system:account', level: 'none' }, ...((access.permissions as unknown[]) ?? [])] });
      return;
    }
    const [seg0, eventId, fileId, ...more] = rest;
    if (seg0 !== 'events' || eventId == null || more.length > 0) { this.send(res, 404, {}); return; }
    const event = account.events.get(eventId);
    if (event == null) { this.send(res, 404, { error: { id: 'unknown-resource' } }); return; }
    if (req.method === 'GET' && fileId == null) { this.send(res, 200, { event }); return; }
    if (req.method === 'GET' && fileId != null) {
      const bytes = this.oversizeBytes ?? account.files.get(fileId);
      if (bytes == null) { this.send(res, 404, {}); return; }
      res.writeHead(200, { 'content-type': 'application/octet-stream' }).end(bytes);
      return;
    }
    if (req.method === 'PUT' && fileId == null) {
      if (this.putDelayMs > 0) await new Promise((resolve) => setTimeout(resolve, this.putDelayMs));
      if (this.failPut) { this.send(res, 500, {}); return; }
      const update = JSON.parse(body) as { content: Record<string, unknown> };
      event.content = update.content;
      this.puts++;
      this.send(res, 200, { event });
      return;
    }
    this.send(res, 404, {});
  }
}

export interface LinkOptions {
  username?: string;
  passcode?: string;
  left?: number;
  exp?: number;
  accessExpires?: number | null;
  files?: Record<string, Buffer | { size: number, bytes: Buffer }>;
  type?: string;
  trashed?: boolean;
  /** Mint under this kid (default the ring's current). */
  kid?: string;
  /** The record's `accessId`: the access's id by default; null leaves it out. */
  recordAccessId?: string | null;
  noStreamIds?: boolean;
}

export interface MadeLink { username: string, id: string, eventId: string, token: string }

export const JWE = Buffer.from('eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwiY3R5IjoiYXBwbGljYXRpb24vZmhpcitqc29uIn0..aXYxMjM0NTY3ODkw.Y2lwaGVydGV4dA.dGFnMTIzNDU2Nzg5MDEyMzQ');

export async function makeLink (core: FakeCore, ring: KeyRing, opts: LinkOptions = {}): Promise<MadeLink> {
  const username = opts.username ?? 'alice';
  const account = core.account(username);
  const id = randomBytes(32).toString('base64url');
  const kid = opts.kid ?? ring.current;
  const token = linkToken(ring.get(kid)!, username, id);
  const eventId = cuid();
  const accessId = cuid();
  const exp = opts.exp ?? Math.floor(Date.now() / 1000) + 7 * 86400;
  account.accesses.push({ id: accessId, type: 'shared', token, expires: opts.accessExpires === undefined ? exp : opts.accessExpires, clientData: { shl: { record: eventId } } });
  const content: Record<string, unknown> = { label: 'Summary', exp, scopeKeys: ['allergy'], demographics: true };
  if (opts.recordAccessId !== null) content.accessId = opts.recordAccessId ?? accessId;
  if (opts.passcode != null) {
    const salt = randomBytes(16);
    content.passcode = { kid: ring.current, salt: salt.toString('base64url'), iter: PASSCODE_ITER, verifier: await passcodeVerifier(ring.get(ring.current)!, opts.passcode, salt, PASSCODE_ITER) };
    content.attempts = { max: 10, left: opts.left ?? 10 };
  }
  const attachments: FakeAttachment[] = [];
  for (const [fileName, f] of Object.entries(opts.files ?? { 'ips.jwe': JWE })) {
    const fileId = cuid();
    const bytes = Buffer.isBuffer(f) ? f : f.bytes;
    attachments.push({ id: fileId, fileName, type: 'application/jose', size: Buffer.isBuffer(f) ? f.length : f.size });
    account.files.set(fileId, bytes);
  }
  const event: FakeEvent = { id: eventId, type: opts.type ?? RECORD_TYPE, streamIds: [RECORD_STREAM], ...(opts.trashed === true ? { trashed: true } : {}), content, attachments };
  if (opts.noStreamIds === true) delete (event as Partial<FakeEvent>).streamIds;
  account.events.set(eventId, event);
  return { username, id, eventId, token };
}

export interface Harness {
  core: FakeCore;
  app: ShlApp;
  ring: KeyRing;
  url: string;
  clock: { t: number };
  logs: string[];
  stop: () => Promise<void>;
}

export async function harness (opts: { keys?: string | null, currentKid?: string, limits?: Partial<Limits>, apiAccess?: boolean, canaryLink?: (core: FakeCore, ring: KeyRing) => Promise<string | null>, trust?: boolean, checkTtlMs?: number } = {}): Promise<Harness> {
  const core = new FakeCore();
  await core.start();
  const ring = parseKeys(opts.keys === undefined ? SHL_KEYS : (opts.keys ?? SHL_KEYS), opts.currentKid);
  const clock = { t: Date.now() };
  const logs: string[] = [];
  const canaryLink = opts.canaryLink != null ? await opts.canaryLink(core, ring) : null;
  const server = http.createServer();
  const url = await listen(server);
  const app = createShl({
    publicBase: url + BASE,
    apiTemplate: core.template,
    coreUrl: core.origin,
    keys: opts.keys === null ? null : ring,
    core: createCoreClient({ timeoutMs: 3000 }),
    apiAccess: opts.apiAccess ?? false,
    canaryLink,
    now: () => clock.t,
    log: (m) => logs.push(m),
    checkTtlMs: opts.checkTtlMs ?? 0,
    ...(opts.limits != null ? { limits: opts.limits } : {})
  });
  server.on('request', createListener(app, { basePath: BASE, trustAdapterHeaders: opts.trust ?? false, log: (m) => logs.push(m) }));
  return { core, app, ring, url, clock, logs, stop: async () => { await close(server); await core.stop(); } };
}

export async function postJson (url: string, body: unknown, headers: Record<string, string> = {}): Promise<{ status: number, text: string, json: unknown, headers: Headers }> {
  const res = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: typeof body === 'string' ? body : JSON.stringify(body) });
  const text = await res.text();
  let json: unknown = null;
  try { json = JSON.parse(text); } catch { /* raw */ }
  return { status: res.status, text, json, headers: res.headers };
}

export async function getRaw (url: string): Promise<{ status: number, bytes: Buffer, headers: Headers }> {
  const res = await fetch(url);
  return { status: res.status, bytes: Buffer.from(await res.arrayBuffer()), headers: res.headers };
}
