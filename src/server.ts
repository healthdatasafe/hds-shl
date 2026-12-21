/**
 * node:http server around the hds-shl handler. Everything is served below `BASE_PATH` (default `/adapter/shl`, the
 * path the core forwards to its sidecar, unchanged); `/status`, `/health` and `/health/canary` also answer at the host
 * root (the deploy healthcheck). CORS is `*`: callers present a bearer token or a capability URL, never a cookie.
 * Every answer carries `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.
 *
 * The environment is documented in README.md. A missing or malformed `SHL_KEYS` does not stop the process: it logs
 * `SHL_KEYS_INVALID`, `/health` answers 503 and the link routes 503, so the synthetic sees it. Every other
 * misconfiguration stops the start. One process per lock directory (`SHL_LOCK_DIR`, lock.ts).
 */
import fs from 'node:fs';
import http from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { fileURLToPath } from 'node:url';
import process, { argv, env } from 'node:process';
import { createCoreClient, USERNAME_RE } from './core.ts';
import { KeysError, parseKeys } from './keys.ts';
import type { KeyRing } from './keys.ts';
import { clientIp } from './limit.ts';
import { acquireInstanceLock } from './lock.ts';
import { observabilityFromEnv, statusClassOf } from './observability.ts';
import type { ShlObservability } from './observability.ts';
import { createShl, LINK_ID_RE, NOT_FOUND_BODY } from './shl.ts';
import type { ShlApp, ShlConfig, ShlResponse } from './shl.ts';
import { name, version } from './index.ts';

const CORS = { 'access-control-allow-origin': '*', 'access-control-expose-headers': 'retry-after, content-length' };
const PREFLIGHT = { 'access-control-allow-methods': 'GET, POST, OPTIONS', 'access-control-allow-headers': 'authorization, accept, content-type', 'access-control-max-age': '600' };
/** A request body is a small JSON object. */
export const MAX_BODY = 16_384;
const ROOT_PATHS = new Set(['/status', '/health', '/health/canary']);

const KNOWN_METHODS = new Set(['GET', 'POST', 'OPTIONS', 'PUT', 'DELETE', 'HEAD', 'PATCH']);

export function createListener (app: ShlApp, opts: { basePath: string, obs?: ShlObservability | null, trustAdapterHeaders?: boolean, log?: (msg: string) => void }): (req: IncomingMessage, res: ServerResponse) => void {
  const base = opts.basePath.replace(/\/+$/, '');
  const obs = opts.obs ?? null;
  const trust = opts.trustAdapterHeaders === true;
  const log = opts.log ?? ((msg: string) => { console.log(`[hds-shl] ${msg}`); });
  return (req, res) => {
    const start = performance.now();
    const done = (r: ShlResponse): void => {
      try {
        const headers = { ...CORS, ...(r.route === 'OPTIONS' ? PREFLIGHT : {}), ...r.headers, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' };
        res.writeHead(r.status, headers);
        res.end(r.raw ?? (r.body === undefined ? undefined : JSON.stringify(r.body)));
      } catch {
        res.destroy();
        return;
      }
      try {
        obs?.recordCall(r.route, statusClassOf(r.status), performance.now() - start);
        for (const e of r.errors) obs?.recordError(e);
      } catch { /* telemetry never breaks a response */ }
    };
    let url: URL;
    try {
      url = new URL(req.url ?? '/', 'http://shl');
    } catch {
      req.resume();
      done({ status: 404, headers: { 'content-type': 'application/json' }, raw: NOT_FOUND_BODY, route: 'UNROUTED', errors: [] });
      return;
    }
    const p = url.pathname;
    const rel = p === base || p.startsWith(base + '/') ? (p.slice(base.length) || '/') : ROOT_PATHS.has(p) ? p : null;
    if (rel == null) {
      req.resume();
      done({ status: 404, headers: { 'content-type': 'application/json' }, raw: NOT_FOUND_BODY, route: 'UNROUTED', errors: [] });
      return;
    }
    const call = (body?: string): void => {
      const authorization = req.headers.authorization;
      app.handle({
        method: req.method ?? 'GET',
        path: rel,
        query: url.searchParams,
        ip: clientIp(req, trust),
        ...(authorization != null ? { authorization } : {}),
        ...(body != null ? { body } : {})
      }).then(done, () => {
        // A fixed line: no message, no path (either could carry a link id or a token).
        log(`INTERNAL on ${KNOWN_METHODS.has(req.method ?? '') ? req.method! : 'OTHER'}`);
        res.destroy();
      });
    };
    if (req.method !== 'POST') {
      req.resume();
      call();
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    let refused = false;
    req.on('data', (c: Buffer) => {
      if (refused) return;
      size += c.length;
      if (size <= MAX_BODY) { chunks.push(c); return; }
      // Answer and drop the connection as soon as the body is too large: nothing more is read.
      refused = true;
      chunks.length = 0;
      res.once('finish', () => { req.destroy(); });
      done({ status: 413, headers: { 'content-type': 'application/json', connection: 'close' }, body: { error: 'body-too-large' }, route: 'UNROUTED', errors: ['BAD_REQUEST'] });
    });
    req.on('error', () => { res.destroy(); });
    req.on('end', () => {
      if (refused) return;
      call(Buffer.concat(chunks).toString('utf8'));
    });
  };
}

export interface EnvConfig {
  shl: Omit<ShlConfig, 'core' | 'log'>;
  basePath: string;
  lockDir: string;
  port: number;
  host: string;
  trustAdapterHeaders: boolean;
  /** Why `SHL_KEYS` was refused (no key material), or null. */
  keysError: string | null;
}

/** `SHL_LINK_APPS`: app ids, comma separated; unset: the default list; each an app id the core accepts */
function linkApps (value: string | undefined): string[] | undefined {
  if (value == null) return undefined;
  const ids = value.split(',').map((s) => s.trim()).filter((s) => s !== '');
  if (ids.some((id) => !/^[A-Za-z0-9._-]{1,64}$/.test(id))) throw new Error('SHL_LINK_APPS must be app ids, comma separated');
  return ids;
}

/** Reads the environment; throws on a misconfiguration that must stop the start (not on `SHL_KEYS`). */
export function configFromEnv (e: Record<string, string | undefined>): EnvConfig {
  const set = (k: string): string | undefined => (e[k] != null && e[k] !== '' ? e[k] : undefined);
  const missing = ['PUBLIC_ORIGIN', 'API_ENDPOINT_TEMPLATE', 'CORE_URL'].filter((k) => set(k) == null);
  if (missing.length > 0) throw new Error(`missing environment: ${missing.join(', ')}`);
  const origin = set('PUBLIC_ORIGIN')!;
  if (!URL.canParse(origin) || new URL(origin).origin !== origin.replace(/\/+$/, '')) throw new Error('PUBLIC_ORIGIN must be an origin (scheme, host, port), no path');
  const basePath = (set('BASE_PATH') ?? '/adapter/shl').replace(/\/+$/, '');
  if (!/^(\/[A-Za-z0-9._-]+)+$/.test(basePath)) throw new Error('BASE_PATH must be a path such as /adapter/shl');
  const template = set('API_ENDPOINT_TEMPLATE')!;
  const probe = template.replace('{username}', 'abcde');
  if (!template.includes('{username}') || !template.endsWith('/') || !URL.canParse(probe) || !/^https?:$/.test(new URL(probe).protocol)) {
    throw new Error('API_ENDPOINT_TEMPLATE must be an http(s) URL with {username}, ending with /');
  }
  const coreUrl = set('CORE_URL')!;
  if (!URL.canParse(coreUrl)) throw new Error('CORE_URL must be a URL');
  let keys: KeyRing | null = null;
  let keysError: string | null = null;
  try {
    keys = parseKeys(e.SHL_KEYS, e.SHL_CURRENT_KID);
  } catch (err) {
    if (!(err instanceof KeysError)) throw err;
    keysError = err.message;
  }
  const canary = set('SHL_CANARY_LINK') ?? null;
  if (canary != null) {
    const [u, id, ...rest] = canary.split('/');
    if (rest.length > 0 || u == null || id == null || !USERNAME_RE.test(u) || !LINK_ID_RE.test(id)) throw new Error('SHL_CANARY_LINK must be <username>/<id>');
  }
  const port = Number(set('PORT') ?? 4451);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('PORT must be a TCP port');
  return {
    shl: { publicBase: origin.replace(/\/+$/, '') + basePath, apiTemplate: template, coreUrl, keys, apiAccess: set('SHL_API_ACCESS') === 'true', canaryLink: canary, linkApps: linkApps(set('SHL_LINK_APPS')) },
    basePath,
    lockDir: set('SHL_LOCK_DIR') ?? '/var/lib/hds-shl',
    port,
    host: set('HOST') ?? '0.0.0.0',
    trustAdapterHeaders: set('TRUST_ADAPTER_HEADERS') === 'true',
    keysError
  };
}

async function main (): Promise<void> {
  const log = (msg: string): void => { console.log(`[hds-shl] ${msg}`); };
  const cfg = configFromEnv(env);
  if (cfg.keysError != null) log(`SHL_KEYS_INVALID: ${cfg.keysError}; /health answers 503 and links are not served`);
  fs.mkdirSync(cfg.lockDir, { recursive: true });
  const lock = await acquireInstanceLock(cfg.lockDir);
  const app = createShl({ ...cfg.shl, core: createCoreClient(), log });
  const server = http.createServer(createListener(app, { basePath: cfg.basePath, obs: observabilityFromEnv(env, log), trustAdapterHeaders: cfg.trustAdapterHeaders, log }));
  server.requestTimeout = 15_000;
  server.headersTimeout = 10_000;
  const stop = (): void => {
    server.close();
    lock.release();
    process.exit(0);
  };
  process.once('SIGTERM', stop);
  process.once('SIGINT', stop);
  server.listen(cfg.port, cfg.host, () => {
    log(`${name} ${version} listening on ${cfg.host}:${cfg.port}, base ${cfg.basePath}, keys ${cfg.shl.keys != null ? `${cfg.shl.keys.kids.length} kid(s), current ${cfg.shl.keys.current}` : 'INVALID'}${cfg.trustAdapterHeaders ? ', client address from X-Forwarded-For' : ''}${cfg.shl.apiAccess === true ? ', api-token flag on (stub)' : ''}${cfg.shl.canaryLink != null ? ', canary set' : ''}`);
  });
}

if (argv[1] === fileURLToPath(import.meta.url)) {
  main().catch((err: unknown) => {
    console.error(`[hds-shl] start refused: ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 1;
  });
}
