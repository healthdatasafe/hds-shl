/**
 * The few Pryv API calls hds-shl makes, as an ordinary Pryv client (adapter contract § 2). Every call has a timeout,
 * never follows a redirect (`redirect: 'manual'`) and reads at most a fixed number of bytes.
 *
 * An answer is `ok`, `refused` (the core answered and said no: any 3xx or 4xx but 408 and 429, a 421 `wrong-core`
 * included) or `unreachable` (network error, timeout, 5xx, 408, 429, an answer too large or not JSON).
 */

/** The core's username pattern (open-pryv.io `USERNAME_REGEXP_STR`), checked before any core URL is built. */
export const USERNAME_RE = /^[a-z0-9][a-z0-9-]{3,58}[a-z0-9]$/;
/** A Pryv event id (cuid). */
export const EVENT_ID_RE = /^c[a-z0-9]{24}$/;
const FILE_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const MAX_JSON_BYTES = 1_048_576;

export type CoreResult<T> = { kind: 'ok', value: T } | { kind: 'refused' } | { kind: 'unreachable' };

export interface AccessInfo {
  id?: string;
  type?: string;
  /** An app access's app id (the name it was created under) */
  name?: string;
  permissions?: Array<{ streamId?: string, level?: string }>;
  expires?: number | null;
  clientData?: Record<string, unknown> | null;
  user?: { username?: string };
}

export interface PryvAttachment {
  id: string;
  fileName: string;
  type?: string;
  size?: number;
}

export interface PryvEvent {
  id: string;
  type?: string;
  streamIds?: string[];
  trashed?: boolean;
  content?: unknown;
  attachments?: PryvAttachment[];
}

export interface CoreClient {
  accessInfo: (api: string, token: string) => Promise<CoreResult<AccessInfo>>;
  getEvent: (api: string, token: string, eventId: string) => Promise<CoreResult<PryvEvent>>;
  updateContent: (api: string, token: string, eventId: string, content: unknown) => Promise<CoreResult<PryvEvent>>;
  /** The attachment bytes; `refused` when the core says no or the file is larger than `maxBytes`. */
  getAttachment: (api: string, token: string, eventId: string, fileId: string, maxBytes: number) => Promise<CoreResult<Buffer>>;
  serviceInfo: (coreUrl: string) => Promise<CoreResult<unknown>>;
}

class TooLarge extends Error {}

async function readCapped (res: Response, maxBytes: number): Promise<Buffer> {
  const declared = Number(res.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) {
    await res.body?.cancel().catch(() => {});
    throw new TooLarge();
  }
  if (res.body == null) return Buffer.alloc(0);
  const reader = res.body.getReader();
  const chunks: Buffer[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new TooLarge();
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks);
}

function classify (status: number): 'ok' | 'refused' | 'unreachable' {
  if (status >= 200 && status < 300) return 'ok';
  if (status === 408 || status === 429 || status >= 500) return 'unreachable';
  return 'refused';
}

/** `{username}` of the API endpoint template filled, after the username was checked against `USERNAME_RE`. */
export function apiFor (template: string, username: string): string {
  if (!USERNAME_RE.test(username)) throw new Error('invalid username');
  return template.replace('{username}', username);
}

/**
 * A fetch failure on an account address whose host does not exist (`ENOTFOUND`: a per-user host of no account) is a
 * refusal, so it answers as every other refused link does. A temporary DNS failure (`EAI_AGAIN`), a timeout or a
 * connection error stays `unreachable`, and so does every failure of a platform call (`/service/info`).
 */
export function fetchFailureKind (err: unknown, accountScoped: boolean): 'refused' | 'unreachable' {
  const code = (err as { cause?: { code?: unknown } } | null)?.cause?.code;
  return accountScoped && code === 'ENOTFOUND' ? 'refused' : 'unreachable';
}

export function createCoreClient (opts: { timeoutMs?: number, fetchImpl?: typeof fetch } = {}): CoreClient {
  const timeoutMs = opts.timeoutMs ?? 5000;
  const fetchImpl = opts.fetchImpl ?? fetch;

  type Init = { method?: string, token?: string, body?: unknown, account: boolean };

  async function call (url: string, init: Init, maxBytes: number, tooLarge: 'refused' | 'unreachable'): Promise<CoreResult<Buffer>> {
    const headers: Record<string, string> = { accept: 'application/json' };
    if (init.token != null) headers.authorization = init.token;
    if (init.body !== undefined) headers['content-type'] = 'application/json';
    let res: Response;
    try {
      res = await fetchImpl(url, {
        method: init.method ?? 'GET',
        headers,
        redirect: 'manual',
        signal: AbortSignal.timeout(timeoutMs),
        ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {})
      });
    } catch (err) {
      return { kind: fetchFailureKind(err, init.account) };
    }
    const kind = classify(res.status);
    if (kind !== 'ok') {
      await res.body?.cancel().catch(() => {});
      return { kind };
    }
    try {
      return { kind: 'ok', value: await readCapped(res, maxBytes) };
    } catch (e) {
      return { kind: e instanceof TooLarge ? tooLarge : 'unreachable' };
    }
  }

  // A JSON answer above 1 MB is not a core answering normally: `unreachable`. A file above its cap: `refused`.
  async function json<T> (url: string, init: Init): Promise<CoreResult<T>> {
    const r = await call(url, init, MAX_JSON_BYTES, 'unreachable');
    if (r.kind !== 'ok') return r;
    try {
      return { kind: 'ok', value: JSON.parse(r.value.toString('utf8')) as T };
    } catch {
      return { kind: 'unreachable' };
    }
  }

  const eventOf = (r: CoreResult<{ event?: PryvEvent }>, eventId: string): CoreResult<PryvEvent> => {
    if (r.kind !== 'ok') return r;
    const e = r.value?.event;
    return e != null && typeof e === 'object' && e.id === eventId ? { kind: 'ok', value: e } : { kind: 'refused' };
  };

  return {
    accessInfo: async (api, token) => {
      const r = await json<AccessInfo>(`${api}access-info`, { token, account: true });
      if (r.kind !== 'ok') return r;
      return r.value != null && typeof r.value === 'object' ? r : { kind: 'refused' };
    },
    getEvent: async (api, token, eventId) => {
      if (!EVENT_ID_RE.test(eventId)) return { kind: 'refused' };
      return eventOf(await json<{ event?: PryvEvent }>(`${api}events/${eventId}`, { token, account: true }), eventId);
    },
    updateContent: async (api, token, eventId, content) => {
      if (!EVENT_ID_RE.test(eventId)) return { kind: 'refused' };
      return eventOf(await json<{ event?: PryvEvent }>(`${api}events/${eventId}`, { method: 'PUT', token, body: { content }, account: true }), eventId);
    },
    getAttachment: async (api, token, eventId, fileId, maxBytes) => {
      if (!EVENT_ID_RE.test(eventId) || !FILE_ID_RE.test(fileId)) return { kind: 'refused' };
      return await call(`${api}events/${eventId}/${fileId}`, { token, account: true }, maxBytes, 'refused');
    },
    serviceInfo: async (coreUrl) => await json<unknown>(`${coreUrl.replace(/\/+$/, '')}/service/info`, { account: false })
  };
}
