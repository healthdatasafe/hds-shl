/**
 * The hds-shl request handler. Paths are relative to the base path (`/adapter/shl`).
 *
 * - `POST /links {username}`: the patient's personal token, or a link-making app's access (`SHL_LINK_APPS`, exactly
 *   `contribute` on `health-links`), mints a new link id and its Pryv token `T`.
 * - `POST /links/passcode {username, passcode}`: a passcode verifier with a server salt and the pepper.
 * - `POST /links/api-token`: 404 unless `SHL_API_ACCESS=true`; then a 0.2.0 stub answering 409.
 * - `POST /<username>/<id> {recipient, passcode?, embeddedLengthMax?}`: the SHL manifest.
 * - `GET /<username>/<id>/f/<name>?k&x&s`: a file of the link, by a signed location valid 600 s.
 * - `GET /health`, `GET /health/canary`, `GET /status`, `GET /manifest.json`.
 *
 * Every refusal of a link (bad username or id, unknown account, wrong core, unknown or revoked link, expired, locked,
 * bad or expired location) is the same 404 body, `NOT_FOUND_BODY`, never cached and never logged with its reason.
 */
import { randomBytes } from 'node:crypto';
import { apiFor, EVENT_ID_RE, USERNAME_RE } from './core.ts';
import type { AccessInfo, CoreClient, PryvEvent } from './core.ts';
import { checkPasscode, isPasscodeRecord, linkToken, locationSignature, mintPasscode, PASSCODE_MAX_CHARS, PASSCODE_MIN_CHARS, passcodeLength, safeEqual } from './keys.ts';
import type { KeyRing, PasscodeRecord } from './keys.ts';
import { createWindowLimiter } from './limit.ts';
import type { WindowLimiter } from './limit.ts';
import { createKeyedLock } from './lock.ts';
import type { KeyedLock } from './lock.ts';
import { buildManifest } from './manifest.ts';
import { name, version } from './index.ts';

export const ROUTES = ['POST /links', 'POST /links/passcode', 'POST /links/api-token', 'POST /:username/:id',
  'GET /:username/:id/f/:name', 'GET /manifest.json', 'GET /status', 'GET /health', 'GET /health/canary', 'OPTIONS',
  'UNROUTED'] as const;
export type Route = typeof ROUTES[number];

/**
 * `SHL_PASSCODE_WRONG` counts every wrong passcode guess (brute force), `SHL_RATE_LIMITED` every 429 (scraping); both
 * are aggregate counters an alert can watch, unlike the rare `SHL_PASSCODE_LOCKOUT`.
 */
export const ERROR_CODES = ['SHL_CORE_UNREACHABLE', 'SHL_KEYS_INVALID', 'SHL_EXCHANGE_REFUSED', 'SHL_PASSCODE_LOCKOUT',
  'SHL_PASSCODE_WRONG', 'SHL_RATE_LIMITED', 'SHL_CANARY_FAILED', 'BAD_REQUEST', 'UNAUTHORIZED'] as const;
export type ErrorCode = typeof ERROR_CODES[number];

/** The one body of every refused link. */
export const NOT_FOUND_BODY = Buffer.from(JSON.stringify({ error: 'not-found' }));
/** A file (JWE) above this size is never served, nor listed. */
export const MAX_FILE_BYTES = 2 * 1024 * 1024;
export const LOCATION_TTL_S = 600;
export const OPENED_MIN_INTERVAL_S = 60;
export const RECIPIENT_MAX_CHARS = 80;
export const RECORD_TYPE = 'health-link/shl-v1';
export const RECORD_STREAM = 'health-links';
/** The app whose app access may make links when `SHL_LINK_APPS` is not set (plan 133 Part D v2) */
export const DEFAULT_LINK_APPS = ['fhir-share'];
/** Attachment name to SHL `contentType`: only these two files are ever served, with these exact values. */
export const SERVED_FILES: Record<string, string> = {
  'ips.jwe': 'application/fhir+json',
  'api.jwe': 'application/smart-api-access'
};
/** A link id: 32 random bytes, base64url, 43 characters. */
export const LINK_ID_RE = /^[A-Za-z0-9_-]{43}$/;

export interface ShlRequest {
  method: string;
  /** Relative to the base path, starting with `/`. */
  path: string;
  query: URLSearchParams;
  authorization?: string;
  body?: string;
  /** The client address (rate limits). */
  ip: string;
}

export interface ShlResponse {
  status: number;
  headers: Record<string, string>;
  /** A JSON body, or raw bytes. */
  body?: unknown;
  raw?: Buffer;
  route: Route;
  errors: ErrorCode[];
}

export interface Limits {
  /** Manifest, location and `/links*` calls per client address and window. */
  ipPerWindow: number;
  /** Manifest and location calls per resolved link and window. */
  linkPerWindow: number;
  /** `/links` calls per account and window; `/links/passcode` has its own table with the same limit. */
  accountPerWindow: number;
  windowMs: number;
  maxKeys: number;
}

export const DEFAULT_LIMITS: Limits = { ipPerWindow: 120, linkPerWindow: 30, accountPerWindow: 20, windowMs: 600_000, maxKeys: 10_000 };

export interface ShlConfig {
  /** Public origin and base path, no trailing slash: `https://demo.datasafe.dev/adapter/shl`. */
  publicBase: string;
  /** The account's API endpoint, `{username}` filled: `https://{username}.api.example.com/`. */
  apiTemplate: string;
  coreUrl: string;
  /** Null when `SHL_KEYS` is missing or malformed: link routes and `/health` answer 503. */
  keys: KeyRing | null;
  core: CoreClient;
  apiAccess?: boolean;
  /** App ids whose app access may make links (`SHL_LINK_APPS`, comma separated; default `fhir-share`). */
  linkApps?: string[];
  /** `<username>/<id>` of the canary link, or null. */
  canaryLink?: string | null;
  now?: () => number;
  log?: (msg: string) => void;
  limits?: Partial<Limits>;
  /** `/health` and `/health/canary` run at most once per this many ms. */
  checkTtlMs?: number;
}

export interface ShlApp {
  handle: (req: ShlRequest) => Promise<ShlResponse>;
  /** Internals exposed to tests. */
  state: { ipLimiter: WindowLimiter, linkLimiter: WindowLimiter, lock: KeyedLock };
}

interface Link {
  username: string;
  id: string;
  api: string;
  token: string;
  access: AccessInfo;
  recordId: string;
}

interface LinkRecord {
  event: PryvEvent;
  content: Record<string, unknown>;
  passcode: PasscodeRecord | null;
  left: number | null;
}

type Outcome<T> = { kind: 'ok', value: T } | { kind: 'gone' } | { kind: 'unreachable' };

const JSON_TYPE = { 'content-type': 'application/json' };

function respond (status: number, body: unknown, route: Route, errors: ErrorCode[] = [], headers: Record<string, string> = {}): ShlResponse {
  return { status, headers: { ...JSON_TYPE, ...headers }, body, route, errors };
}

function notFound (route: Route): ShlResponse {
  return { status: 404, headers: { ...JSON_TYPE }, raw: NOT_FOUND_BODY, route, errors: [] };
}

function tooMany (route: Route, wait: number): ShlResponse {
  return respond(429, { error: 'too-many-requests' }, route, ['SHL_RATE_LIMITED'], { 'retry-after': String(wait) });
}

function unavailable (route: Route, code: ErrorCode): ShlResponse {
  return respond(503, { error: 'unavailable' }, route, [code]);
}

function parseObject (text: string | undefined): Record<string, unknown> | null {
  if (text == null || text === '') return null;
  try {
    const v = JSON.parse(text) as unknown;
    return v != null && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : null;
  } catch {
    return null;
  }
}

/** Text chosen by a stranger, stored in the patient's vault: control and format characters out, 80 characters at most. */
export function sanitizeRecipient (recipient: string): string {
  return [...recipient.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').trim()].slice(0, RECIPIENT_MAX_CHARS).join('');
}

const isObject = (v: unknown): v is Record<string, unknown> => v != null && typeof v === 'object' && !Array.isArray(v);

/** A compact JWE: five base64url parts (the encrypted key part empty with `dir`). Anything else is never served. */
export const COMPACT_JWE_RE = /^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]*){4}$/;

export function createShl (config: ShlConfig): ShlApp {
  const now = config.now ?? Date.now;
  const nowS = (): number => Math.floor(now() / 1000);
  const log = config.log ?? ((msg: string) => { console.log(`[hds-shl] ${msg}`); });
  const limits = { ...DEFAULT_LIMITS, ...config.limits };
  const limiter = (limit: number): WindowLimiter => createWindowLimiter({ limit, windowMs: limits.windowMs, maxKeys: limits.maxKeys, now });
  const ipLimiter = limiter(limits.ipPerWindow);
  const linkLimiter = limiter(limits.linkPerWindow);
  const accountLimiter = limiter(limits.accountPerWindow);
  const passcodeLimiter = limiter(limits.accountPerWindow);
  const lock = createKeyedLock();
  const publicBase = config.publicBase.replace(/\/+$/, '');
  const keys = config.keys;
  const checkTtlMs = config.checkTtlMs ?? 30_000;
  const linkApps = new Set(config.linkApps ?? DEFAULT_LINK_APPS);
  /** Exactly `contribute` on the records' root, besides the core's own entries (`:_system:…`, `:_audit:…`) */
  const onlyContributeOnLinks = (permissions: AccessInfo['permissions']): boolean => {
    const own = (Array.isArray(permissions) ? permissions : []).filter((p) => !(typeof p?.streamId === 'string' && p.streamId.startsWith(':_')));
    return own.length === 1 && own[0]?.streamId === RECORD_STREAM && own[0]?.level === 'contribute';
  };

  const signal = (code: ErrorCode, route: Route): void => { log(`${code} on ${route}`); };

  /** The SHL contentType of a file name that may be served; `api.jwe` only with `SHL_API_ACCESS`. */
  const served = (fileName: string): string | undefined => {
    if (!Object.hasOwn(SERVED_FILES, fileName)) return undefined;
    if (fileName === 'api.jwe' && config.apiAccess !== true) return undefined;
    return SERVED_FILES[fileName];
  };

  // --- link resolution ------------------------------------------------------------------------------------------

  /** Derives `T` per kid and asks the core which access it is; the first kid that resolves wins. */
  async function resolveLink (ring: KeyRing, username: string, id: string): Promise<Outcome<Link>> {
    if (!USERNAME_RE.test(username) || !LINK_ID_RE.test(id)) return { kind: 'gone' };
    const api = apiFor(config.apiTemplate, username);
    let unreachable = false;
    for (const kid of ring.kids) {
      const token = linkToken(ring.get(kid)!, username, id);
      const r = await config.core.accessInfo(api, token);
      if (r.kind === 'unreachable') { unreachable = true; continue; }
      if (r.kind === 'refused') continue;
      const access = r.value;
      if (access.type !== 'shared') return { kind: 'gone' };
      if (access.user?.username != null && access.user.username !== username) return { kind: 'gone' };
      if (typeof access.expires === 'number' && nowS() >= access.expires) return { kind: 'gone' };
      const shl = isObject(access.clientData) ? access.clientData.shl : undefined;
      const recordId = isObject(shl) ? shl.record : undefined;
      if (typeof recordId !== 'string' || !EVENT_ID_RE.test(recordId)) return { kind: 'gone' };
      return { kind: 'ok', value: { username, id, api, token, access, recordId } };
    }
    return { kind: unreachable ? 'unreachable' : 'gone' };
  }

  /** Reads the link's record and applies every rule but the passcode: trashed, type, stream, expiry, lock. */
  async function loadRecord (link: Link): Promise<Outcome<LinkRecord>> {
    const r = await config.core.getEvent(link.api, link.token, link.recordId);
    if (r.kind !== 'ok') return { kind: r.kind === 'refused' ? 'gone' : 'unreachable' };
    const event = r.value;
    if (event.trashed === true || event.type !== RECORD_TYPE) return { kind: 'gone' };
    if (!Array.isArray(event.streamIds) || !event.streamIds.includes(RECORD_STREAM)) return { kind: 'gone' };
    const content = event.content;
    if (!isObject(content)) return { kind: 'gone' };
    const t = nowS();
    // The earlier of the record's `exp` (from the browser) and the access's `expires` (from the core) wins.
    if (typeof content.exp !== 'number' || !Number.isFinite(content.exp) || t >= content.exp) return { kind: 'gone' };
    if (typeof link.access.expires === 'number' && t >= link.access.expires) return { kind: 'gone' };
    // The record must name the very access that pointed at it.
    if (typeof content.accessId !== 'string' || content.accessId !== link.access.id) return { kind: 'gone' };
    if (content.passcode == null) return { kind: 'ok', value: { event, content, passcode: null, left: null } };
    if (!isPasscodeRecord(content.passcode)) return { kind: 'gone' };
    const attempts = content.attempts;
    if (!isObject(attempts) || typeof attempts.left !== 'number' || !Number.isInteger(attempts.left)) return { kind: 'gone' };
    if (attempts.left <= 0) return { kind: 'gone' };
    return { kind: 'ok', value: { event, content, passcode: content.passcode, left: attempts.left } };
  }

  /** The bytes of a served file of the record: 2 MB at most, and a compact JWE, else `gone`. */
  async function readFile (link: Link, record: LinkRecord, fileName: string): Promise<Outcome<Buffer>> {
    if (served(fileName) == null) return { kind: 'gone' };
    const att = (record.event.attachments ?? []).find((a) => a.fileName === fileName);
    if (att == null || (typeof att.size === 'number' && att.size > MAX_FILE_BYTES)) return { kind: 'gone' };
    const r = await config.core.getAttachment(link.api, link.token, record.event.id, att.id, MAX_FILE_BYTES);
    if (r.kind !== 'ok') return { kind: r.kind === 'refused' ? 'gone' : 'unreachable' };
    if (!COMPACT_JWE_RE.test(r.value.toString('latin1'))) return { kind: 'gone' };
    return { kind: 'ok', value: r.value };
  }

  function location (kid: string, link: Link, fileName: string): string {
    const x = nowS() + LOCATION_TTL_S;
    const s = locationSignature(keys!.get(kid)!, link.username, link.id, fileName, kid, x);
    return `${publicBase}/${link.username}/${link.id}/f/${fileName}?k=${encodeURIComponent(kid)}&x=${x}&s=${s}`;
  }

  /** Writes the whole content read, with `patch` applied (hds-shl is the only updater, under the per-link lock). */
  async function writeContent (link: Link, record: LinkRecord, patch: Record<string, unknown>): Promise<'ok' | 'gone' | 'unreachable'> {
    const r = await config.core.updateContent(link.api, link.token, record.event.id, { ...record.content, ...patch });
    return r.kind === 'ok' ? 'ok' : r.kind === 'refused' ? 'gone' : 'unreachable';
  }

  // --- routes ---------------------------------------------------------------------------------------------------

  async function manifestRoute (req: ShlRequest, username: string, id: string): Promise<ShlResponse> {
    const route: Route = 'POST /:username/:id';
    const ipWait = ipLimiter.take(req.ip);
    if (ipWait > 0) return tooMany(route, ipWait);
    const body = parseObject(req.body);
    const recipient = body != null && typeof body.recipient === 'string' ? sanitizeRecipient(body.recipient) : '';
    if (body == null || recipient === '') return respond(400, { error: 'recipient-required' }, route, ['BAD_REQUEST']);
    if (body.passcode !== undefined && typeof body.passcode !== 'string') return respond(400, { error: 'invalid-passcode' }, route, ['BAD_REQUEST']);
    const passcode = body.passcode as string | undefined;
    const elm = body.embeddedLengthMax;
    const embeddedLengthMax = typeof elm === 'number' && Number.isInteger(elm) && elm >= 0 ? elm : null;
    if (!USERNAME_RE.test(username) || !LINK_ID_RE.test(id)) return notFound(route);
    if (keys == null) return unavailable(route, 'SHL_KEYS_INVALID');
    const resolved = await resolveLink(keys, username, id);
    if (resolved.kind === 'unreachable') { signal('SHL_CORE_UNREACHABLE', route); return unavailable(route, 'SHL_CORE_UNREACHABLE'); }
    if (resolved.kind === 'gone') return notFound(route);
    const link = resolved.value;
    const linkWait = linkLimiter.take(`${username}|${id}`);
    if (linkWait > 0) return tooMany(route, linkWait);

    type Locked = { kind: 'ok', record: LinkRecord } | { kind: 'response', response: ShlResponse };
    const locked: Locked = await lock.run(`${username}|${id}`, async (): Promise<Locked> => {
      const loaded = await loadRecord(link);
      if (loaded.kind === 'unreachable') { signal('SHL_CORE_UNREACHABLE', route); return { kind: 'response', response: unavailable(route, 'SHL_CORE_UNREACHABLE') }; }
      if (loaded.kind === 'gone') return { kind: 'response', response: notFound(route) };
      const record = loaded.value;
      if (record.passcode != null && record.left != null) {
        // No passcode field (a viewer probing first): no decrement.
        if (passcode === undefined) return { kind: 'response', response: respond(401, { remainingAttempts: record.left }, route, ['UNAUTHORIZED']) };
        const right = passcodeLength(passcode) <= PASSCODE_MAX_CHARS && await checkPasscode(keys, record.passcode, passcode);
        if (!right) {
          const left = record.left - 1;
          // The decrement is written before the answer: no write, no answer (a guess is never free).
          const w = await writeContent(link, record, { attempts: { ...(record.content.attempts as Record<string, unknown>), left } });
          if (w === 'gone') return { kind: 'response', response: notFound(route) };
          if (w === 'unreachable') { signal('SHL_CORE_UNREACHABLE', route); return { kind: 'response', response: unavailable(route, 'SHL_CORE_UNREACHABLE') }; }
          const errors: ErrorCode[] = ['UNAUTHORIZED', 'SHL_PASSCODE_WRONG'];
          if (left === 0) { signal('SHL_PASSCODE_LOCKOUT', route); errors.push('SHL_PASSCODE_LOCKOUT'); }
          return { kind: 'response', response: respond(401, { remainingAttempts: left }, route, errors) };
        }
      }
      // The opening: on every successful open of a passcode link, written before the answer (the patient sees who
      // got in, and a failed write means no answer); otherwise count and time at most once a minute, best effort.
      const opened = isObject(record.content.opened) ? record.content.opened : {};
      const lastAt = typeof opened.lastAt === 'number' ? opened.lastAt : null;
      const t = nowS();
      const withPasscode = record.passcode != null;
      if (withPasscode || lastAt == null || t - lastAt >= OPENED_MIN_INTERVAL_S) {
        const count = typeof opened.count === 'number' && Number.isInteger(opened.count) && opened.count >= 0 ? opened.count : 0;
        const w = await writeContent(link, record, { opened: { count: count + 1, lastAt: t, lastRecipient: recipient } });
        if (w === 'unreachable') signal('SHL_CORE_UNREACHABLE', route);
        if (withPasscode && w === 'gone') return { kind: 'response', response: notFound(route) };
        if (withPasscode && w === 'unreachable') return { kind: 'response', response: unavailable(route, 'SHL_CORE_UNREACHABLE') };
      }
      return { kind: 'ok', record };
    });
    if (locked.kind === 'response') return locked.response;

    const record = locked.record;
    const files: Array<{ contentType: string, location: string, embedded?: string }> = [];
    for (const fileName of Object.keys(SERVED_FILES)) {
      const contentType = served(fileName);
      const att = (record.event.attachments ?? []).find((a) => a.fileName === fileName);
      if (contentType == null || att == null || (typeof att.size === 'number' && att.size > MAX_FILE_BYTES)) continue;
      const entry: { contentType: string, location: string, embedded?: string } = { contentType, location: location(keys.current, link, fileName) };
      if (embeddedLengthMax != null && typeof att.size === 'number' && att.size <= embeddedLengthMax) {
        const bytes = await readFile(link, record, fileName);
        if (bytes.kind === 'ok' && bytes.value.length <= embeddedLengthMax) entry.embedded = bytes.value.toString('utf8');
      }
      files.push(entry);
    }
    return respond(200, { status: 'finalized', files }, route);
  }

  async function fileRoute (req: ShlRequest, username: string, id: string, fileName: string): Promise<ShlResponse> {
    const route: Route = 'GET /:username/:id/f/:name';
    const ipWait = ipLimiter.take(req.ip);
    if (ipWait > 0) return tooMany(route, ipWait);
    if (keys == null) return unavailable(route, 'SHL_KEYS_INVALID');
    const kid = req.query.get('k') ?? '';
    const xs = req.query.get('x') ?? '';
    const s = req.query.get('s') ?? '';
    const sub = keys.get(kid);
    if (served(fileName) == null || !USERNAME_RE.test(username) || !LINK_ID_RE.test(id) || sub == null || !/^\d{1,12}$/.test(xs)) return notFound(route);
    const x = Number(xs);
    const t = nowS();
    if (x < t || x > t + LOCATION_TTL_S) return notFound(route);
    if (!safeEqual(locationSignature(sub, username, id, fileName, kid, x), s)) return notFound(route);
    const resolved = await resolveLink(keys, username, id);
    if (resolved.kind === 'unreachable') { signal('SHL_CORE_UNREACHABLE', route); return unavailable(route, 'SHL_CORE_UNREACHABLE'); }
    if (resolved.kind === 'gone') return notFound(route);
    const link = resolved.value;
    const loaded = await loadRecord(link);
    if (loaded.kind === 'unreachable') { signal('SHL_CORE_UNREACHABLE', route); return unavailable(route, 'SHL_CORE_UNREACHABLE'); }
    if (loaded.kind === 'gone') return notFound(route);
    // Counted only once the record passed every check: a dead link never takes a slot.
    const linkWait = linkLimiter.take(`${username}|${id}`);
    if (linkWait > 0) return tooMany(route, linkWait);
    const bytes = await readFile(link, loaded.value, fileName);
    if (bytes.kind === 'unreachable') { signal('SHL_CORE_UNREACHABLE', route); return unavailable(route, 'SHL_CORE_UNREACHABLE'); }
    if (bytes.kind === 'gone') return notFound(route);
    return { status: 200, headers: { 'content-type': 'application/jose' }, raw: bytes.value, route, errors: [] };
  }

  /**
   * The token in `authorization` must be valid on `username`'s account and be either her personal token, or the access
   * of a link-making app (plan 133 DESIGN-FHIR-SHARE.md § 5): type `app`, created under a name in `linkApps`, holding
   * exactly `contribute` on `health-links` (the core's own `:_…` entries aside). Read on every call, so an app access
   * widened later fails closed. The name is the app the person consented to, not a proof: an app holding only that
   * permission can share nothing it could not already write.
   */
  async function maker (req: ShlRequest, username: string): Promise<'ok' | 'unauthorized' | 'unreachable'> {
    const token = req.authorization;
    if (token == null || token === '' || token.length > 512) return 'unauthorized';
    const r = await config.core.accessInfo(apiFor(config.apiTemplate, username), token);
    if (r.kind === 'unreachable') return 'unreachable';
    if (r.kind === 'refused') return 'unauthorized';
    const a = r.value;
    if (a.user?.username !== username) return 'unauthorized';
    if (a.type === 'personal') return 'ok';
    return a.type === 'app' && typeof a.name === 'string' && linkApps.has(a.name) && onlyContributeOnLinks(a.permissions) ? 'ok' : 'unauthorized';
  }

  async function linksRoute (req: ShlRequest, withPasscode: boolean): Promise<ShlResponse> {
    const route: Route = withPasscode ? 'POST /links/passcode' : 'POST /links';
    const ipWait = ipLimiter.take(req.ip);
    if (ipWait > 0) return tooMany(route, ipWait);
    const body = parseObject(req.body);
    if (body == null || typeof body.username !== 'string' || !USERNAME_RE.test(body.username)) return respond(400, { error: 'invalid-username' }, route, ['BAD_REQUEST']);
    const username = body.username;
    if (withPasscode) {
      // The server picks the salt (else the route would test guesses against any stored verifier); a body carrying anything else (salt, iter, verifier, kid) is refused.
      if (Object.keys(body).some((k) => k !== 'username' && k !== 'passcode')) return respond(400, { error: 'unexpected-field' }, route, ['BAD_REQUEST']);
      if (typeof body.passcode !== 'string') return respond(400, { error: 'invalid-passcode' }, route, ['BAD_REQUEST']);
      const n = passcodeLength(body.passcode);
      if (n < PASSCODE_MIN_CHARS || n > PASSCODE_MAX_CHARS) return respond(400, { error: 'invalid-passcode' }, route, ['BAD_REQUEST']);
    } else if (Object.keys(body).some((k) => k !== 'username')) {
      return respond(400, { error: 'unexpected-field' }, route, ['BAD_REQUEST']);
    }
    if (keys == null) return unavailable(route, 'SHL_KEYS_INVALID');
    const auth = await maker(req, username);
    if (auth === 'unreachable') { signal('SHL_CORE_UNREACHABLE', route); return unavailable(route, 'SHL_CORE_UNREACHABLE'); }
    if (auth === 'unauthorized') return respond(401, { error: 'unauthorized' }, route, ['UNAUTHORIZED']);
    const wait = (withPasscode ? passcodeLimiter : accountLimiter).take(username);
    if (wait > 0) return tooMany(route, wait);
    if (withPasscode) return respond(200, await mintPasscode(keys, body.passcode as string), route);
    const id = randomBytes(32).toString('base64url');
    return respond(200, { id, token: linkToken(keys.get(keys.current)!, username, id) }, route);
  }

  function apiTokenRoute (): ShlResponse {
    const route: Route = 'POST /links/api-token';
    if (config.apiAccess !== true) return notFound(route);
    // STUB (0.2.0 work): exchange the link's API access token at the core for a SMART access token. Not implemented:
    // no core offers that exchange yet, so with the flag on a client meets the answer it will get from such a core.
    return respond(409, { error: 'core-lacks-grant' }, route, ['SHL_EXCHANGE_REFUSED']);
  }

  // --- health ---------------------------------------------------------------------------------------------------

  function cached<T> (check: () => Promise<T>): () => Promise<T> {
    let last: { at: number, p: Promise<T> } | null = null;
    return async () => {
      if (last == null || now() - last.at >= checkTtlMs) last = { at: now(), p: check() };
      return await last.p;
    };
  }

  const health = cached(async () => {
    const core = (await config.core.serviceInfo(config.coreUrl)).kind === 'ok';
    return { keys: keys != null, core };
  });

  async function canaryResolves (): Promise<boolean> {
    const parts = (config.canaryLink ?? '').split('/');
    if (keys == null || parts.length !== 2) return false;
    const [username, id] = parts as [string, string];
    const resolved = await resolveLink(keys, username, id);
    if (resolved.kind !== 'ok') return false;
    const loaded = await loadRecord(resolved.value);
    // A canary with a passcode is a failure: the synthetic must never spend or need one.
    if (loaded.kind !== 'ok' || loaded.value.passcode != null) return false;
    return (await readFile(resolved.value, loaded.value, 'ips.jwe')).kind === 'ok';
  }

  // Logged here, so once per cache period, not once per call.
  const canaryCheck = cached(async (): Promise<boolean> => {
    const ok = await canaryResolves();
    if (!ok) signal('SHL_CANARY_FAILED', 'GET /health/canary');
    return ok;
  });

  async function healthRoute (): Promise<ShlResponse> {
    const h = await health();
    const errors: ErrorCode[] = [];
    if (!h.keys) errors.push('SHL_KEYS_INVALID');
    if (!h.core) errors.push('SHL_CORE_UNREACHABLE');
    const ok = errors.length === 0;
    return respond(ok ? 200 : 503, { status: ok ? 'ok' : 'degraded', name, version, keys: h.keys ? 'ok' : 'invalid', core: h.core ? 'ok' : 'unreachable' }, 'GET /health', errors);
  }

  async function canaryRoute (): Promise<ShlResponse> {
    const route: Route = 'GET /health/canary';
    if (config.canaryLink == null || config.canaryLink === '') return notFound(route);
    if (await canaryCheck()) return respond(200, { canary: 'ok' }, route);
    return respond(503, { canary: 'fail' }, route, ['SHL_CANARY_FAILED']);
  }

  async function handle (req: ShlRequest): Promise<ShlResponse> {
    const { method, path } = req;
    if (method === 'OPTIONS') return { status: 204, headers: {}, route: 'OPTIONS', errors: [] };
    if (method === 'GET') {
      if (path === '/status') return respond(200, { status: 'ok', name, version }, 'GET /status');
      if (path === '/health') return await healthRoute();
      if (path === '/health/canary') return await canaryRoute();
      if (path === '/manifest.json') return respond(200, buildManifest(publicBase), 'GET /manifest.json');
    }
    if (method === 'POST') {
      if (path === '/links') return await linksRoute(req, false);
      if (path === '/links/passcode') return await linksRoute(req, true);
      if (path === '/links/api-token') return apiTokenRoute();
    }
    const segs = path.split('/').slice(1);
    if (method === 'POST' && segs.length === 2) return await manifestRoute(req, segs[0]!, segs[1]!);
    if (method === 'GET' && segs.length === 4 && segs[2] === 'f') return await fileRoute(req, segs[0]!, segs[1]!, segs[3]!);
    return notFound('UNROUTED');
  }

  return { handle, state: { ipLimiter, linkLimiter, lock } };
}
