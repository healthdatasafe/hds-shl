/**
 * Keys. `SHL_KEYS` is a JSON object `{"<kid>": "<base64url of 32 bytes>", ...}` and
 * `SHL_CURRENT_KID` names the kid that mints (optional when there is one kid). Each kid's secret is never used
 * directly: three HKDF-SHA256 subkeys are derived from it, one per use, so the token derivation, the location
 * signature and the passcode pepper never share a key.
 *
 * - token:    `T = hex(HMAC-SHA256(K_tok, username + "|" + id))`, the Pryv token of the link's access;
 * - location: `s = base64url(HMAC-SHA256(K_loc, username|id|name|kid|x))`, a file location's signature;
 * - passcode: `verifier = base64url(HMAC-SHA256(K_pass, PBKDF2-SHA256(passcode, salt, iter, 32)))`.
 *
 * Reading tries every kid, the current one first; minting uses the current kid only. Every comparison of a secret
 * value is constant-time.
 */
import { createHmac, hkdfSync, pbkdf2, randomBytes, timingSafeEqual } from 'node:crypto';

export const INFO_TOKEN = 'shl/token/v1';
export const INFO_LOCATION = 'shl/location/v1';
export const INFO_PASSCODE = 'shl/passcode/v1';

export const PASSCODE_ITER = 100_000;
/** A record whose `iter` is outside this range is refused: a writer could otherwise make every guess cost seconds. */
export const PASSCODE_ITER_MAX = 1_000_000;
export const PASSCODE_MIN_CHARS = 6;
export const PASSCODE_MAX_CHARS = 256;

const KID_RE = /^[A-Za-z0-9_-]{1,32}$/;
const KEY_RE = /^[A-Za-z0-9_-]{43}$/;

export interface SubKeys {
  tok: Buffer;
  loc: Buffer;
  pass: Buffer;
}

export interface KeyRing {
  /** The kid that mints. */
  current: string;
  /** Every kid, the current one first. */
  kids: string[];
  get: (kid: string) => SubKeys | undefined;
}

export class KeysError extends Error {}

function subkey (ikm: Buffer, info: string): Buffer {
  return Buffer.from(hkdfSync('sha256', ikm, Buffer.alloc(0), info, 32));
}

export function deriveSubKeys (secret: Buffer): SubKeys {
  return { tok: subkey(secret, INFO_TOKEN), loc: subkey(secret, INFO_LOCATION), pass: subkey(secret, INFO_PASSCODE) };
}

/** Parses `SHL_KEYS` and `SHL_CURRENT_KID`; throws `KeysError` (its message names no key material) when malformed. */
export function parseKeys (raw: string | undefined, currentKid: string | undefined): KeyRing {
  if (raw == null || raw.trim() === '') throw new KeysError('SHL_KEYS is not set');
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new KeysError('SHL_KEYS is not JSON');
  }
  if (parsed == null || typeof parsed !== 'object' || Array.isArray(parsed)) throw new KeysError('SHL_KEYS must be a JSON object');
  const subs = new Map<string, SubKeys>();
  for (const [kid, value] of Object.entries(parsed as Record<string, unknown>)) {
    if (!KID_RE.test(kid)) throw new KeysError('SHL_KEYS: a kid must match ' + String(KID_RE));
    if (typeof value !== 'string' || !KEY_RE.test(value)) throw new KeysError(`SHL_KEYS: the key of kid ${kid} must be 32 bytes in base64url (43 characters)`);
    const secret = Buffer.from(value, 'base64url');
    if (secret.length !== 32) throw new KeysError(`SHL_KEYS: the key of kid ${kid} must be 32 bytes`);
    subs.set(kid, deriveSubKeys(secret));
  }
  if (subs.size === 0) throw new KeysError('SHL_KEYS holds no key');
  let current = currentKid != null && currentKid !== '' ? currentKid : undefined;
  if (current == null) {
    if (subs.size > 1) throw new KeysError('SHL_CURRENT_KID is required when SHL_KEYS holds several kids');
    current = subs.keys().next().value as string;
  }
  if (!subs.has(current)) throw new KeysError('SHL_CURRENT_KID names no kid of SHL_KEYS');
  const kids = [current, ...[...subs.keys()].filter((k) => k !== current)];
  return { current, kids, get: (kid) => subs.get(kid) };
}

/** The link's Pryv token: 64 lowercase hex. */
export function linkToken (keys: SubKeys, username: string, id: string): string {
  return createHmac('sha256', keys.tok).update(`${username}|${id}`).digest('hex');
}

export function locationSignature (keys: SubKeys, username: string, id: string, name: string, kid: string, x: number): string {
  return createHmac('sha256', keys.loc).update(`${username}|${id}|${name}|${kid}|${x}`).digest('base64url');
}

/** Constant-time equality of two strings (their lengths are not secret). */
export function safeEqual (a: string, b: string): boolean {
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

/** Passcode text as compared: Unicode NFC, so the same passcode typed on two keyboards matches. */
export function normalizePasscode (passcode: string): string {
  return passcode.normalize('NFC');
}

export function passcodeLength (passcode: string): number {
  return [...normalizePasscode(passcode)].length;
}

async function pbkdf2Async (passcode: string, salt: Buffer, iter: number): Promise<Buffer> {
  return await new Promise<Buffer>((resolve, reject) => {
    pbkdf2(Buffer.from(normalizePasscode(passcode), 'utf8'), salt, iter, 32, 'sha256', (err, out) => { if (err != null) reject(err); else resolve(out); });
  });
}

export async function passcodeVerifier (keys: SubKeys, passcode: string, salt: Buffer, iter: number): Promise<string> {
  const stretched = await pbkdf2Async(passcode, salt, iter);
  return createHmac('sha256', keys.pass).update(stretched).digest('base64url');
}

export interface PasscodeRecord {
  kid: string;
  salt: string;
  iter: number;
  verifier: string;
}

/** A new verifier with a server-chosen salt, under the current kid (`POST /links/passcode`). */
export async function mintPasscode (ring: KeyRing, passcode: string): Promise<PasscodeRecord> {
  const salt = randomBytes(16);
  const verifier = await passcodeVerifier(ring.get(ring.current)!, passcode, salt, PASSCODE_ITER);
  return { kid: ring.current, salt: salt.toString('base64url'), iter: PASSCODE_ITER, verifier };
}

/** Whether `passcode` matches the record; a record of an unknown kid or out of shape never matches. */
export async function checkPasscode (ring: KeyRing, record: PasscodeRecord, passcode: string): Promise<boolean> {
  const keys = ring.get(record.kid);
  if (keys == null) return false;
  const expected = await passcodeVerifier(keys, passcode, Buffer.from(record.salt, 'base64url'), record.iter);
  return safeEqual(expected, record.verifier);
}

/** Shape check of a stored `passcode` object (the record is written by another program). */
export function isPasscodeRecord (v: unknown): v is PasscodeRecord {
  if (v == null || typeof v !== 'object') return false;
  const r = v as Record<string, unknown>;
  return typeof r.kid === 'string' && KID_RE.test(r.kid) &&
    typeof r.salt === 'string' && /^[A-Za-z0-9_-]{16,64}$/.test(r.salt) &&
    typeof r.iter === 'number' && Number.isInteger(r.iter) && r.iter >= PASSCODE_ITER && r.iter <= PASSCODE_ITER_MAX &&
    typeof r.verifier === 'string' && /^[A-Za-z0-9_-]{43}$/.test(r.verifier);
}
