# hds-shl

[SMART Health Links](https://build.fhir.org/ig/HL7/smart-health-cards-and-links/links-specification.html) (SHL IG
1.0.0) for a [Pryv](https://github.com/pryv/open-pryv.io) core, as used by Health Data Safe. It runs as a sidecar
next to the core, under the adapter route `/adapter/shl/`, and serves the manifest and the encrypted files of the
links a patient made.

hds-shl never sees health data in clear and never holds a decryption key:

- the patient's app builds the summary, encrypts it in the browser (JWE, `dir` + `A256GCM`, a fresh 32-byte key) and
  stores the ciphertext as an attachment of a **link record**, an event of type `health-link/shl-v1` on the
  `health-links` stream of the patient's own account;
- the key travels only inside the `shlink:/` payload given to the recipient;
- hds-shl reaches the record with a **link access**: a `shared` Pryv access whose token `T` it derives from the link
  id with a server secret, and whose only permission is `contribute` on `health-links`.

It keeps no database: the link record holds the passcode verifier, the attempts left and the last opening.

## Routes

All under `BASE_PATH` (default `/adapter/shl`). `/status`, `/health` and `/health/canary` also answer at the host
root.

| Route | Caller | Answers |
|---|---|---|
| `POST /links` `{username}` | patient's app, `authorization: <personal token>`, or a link-making app's access (see below) | `{id, token}`: a new link id (32 random bytes, base64url) and the token `T` to give the link access; 400, 401, 429 |
| `POST /links/passcode` `{username, passcode}` | the same callers | `{kid, salt, iter, verifier}` to store in the record; any other body member (a salt, say) is refused; 400, 401, 429 |
| `POST /links/api-token` | | 404 unless `SHL_API_ACCESS=true`; then 409 `core-lacks-grant` (placeholder for a later release) |
| `POST /<username>/<id>` `{recipient, passcode?, embeddedLengthMax?}` | SHL viewer | the manifest `{status: "finalized", files: [{contentType, location, embedded?}]}`; 400, 401 `{remainingAttempts}`, 404, 429 |
| `GET /<username>/<id>/f/<name>?k=&x=&s=` | SHL viewer | the JWE, `application/jose`; 404 |
| `GET /health` | monitoring | 200 when `SHL_KEYS` is valid and the core answers `/service/info`; else 503 |
| `GET /health/canary` | monitoring | 200 `{"canary":"ok"}` when the canary link resolves end to end, 503 `{"canary":"fail"}` otherwise, 404 when no canary is set |
| `GET /manifest.json` | clients | adapter manifest, `type: "shl"` |
| `GET /status` | deploy check | `{status, name, version}` |

A **link-making app** is an `app` access of the account created under an app id listed in `SHL_LINK_APPS` (default
`fhir-share`) whose permissions are exactly `contribute` on `health-links` (the core's own `:_…` entries aside). It is
read on every call: an app access given any other permission later is refused (401).

Files served: the record's attachment `ips.jwe` as `application/fhir+json` and, only with `SHL_API_ACCESS=true`,
`api.jwe` as `application/smart-api-access`; nothing else, never above 2 MB, and only bytes that are a compact JWE.

## Environment

| Variable | Required | Meaning |
|---|---|---|
| `PUBLIC_ORIGIN` | yes | The public origin the links use, e.g. `https://demo.datasafe.dev`. File locations are `PUBLIC_ORIGIN` + `BASE_PATH` + `/<username>/<id>/f/<name>?...` |
| `API_ENDPOINT_TEMPLATE` | yes | The account API endpoint with `{username}`, ending with `/`: `https://demo.datasafe.dev/{username}/` or `https://{username}.api.example.com/`. The username is checked against the core's username pattern before it is substituted |
| `CORE_URL` | yes | Where the core's `/service/info` answers; `/health` reads `<CORE_URL>/service/info`. On a dnsLess core (username in the path) that is `<host>/reg`, e.g. `https://demo.datasafe.dev/reg`; on a DNS core, the region host |
| `SHL_KEYS` | yes, see note | JSON `{"<kid>": "<32 random bytes, base64url>", ...}`. **Secret state**: replacing or losing it kills every live link. Rotate by adding a kid, making it current, and removing the old kid once its links have expired |
| `SHL_CURRENT_KID` | with several kids | The kid that mints new links, passcodes and locations; reading tries every kid |
| `BASE_PATH` | no | Path the core forwards, default `/adapter/shl` |
| `PORT`, `HOST` | no | Default `4451`, `0.0.0.0` |
| `TRUST_ADAPTER_HEADERS` | no | `true` behind a core that sets `X-Forwarded-For` on adapter routes: the rate limits then key on that client address; otherwise on the TCP peer |
| `SHL_LOCK_DIR` | no | Directory of the single-instance lock file, default `/var/lib/hds-shl` |
| `SHL_CANARY_LINK` | no | `<username>/<id>` of a passcode-less link on a test account, resolved by `GET /health/canary` |
| `SHL_LINK_APPS` | no | App ids whose app access may call `/links*`, comma separated; default `fhir-share` |
| `SHL_API_ACCESS` | no | `true` turns `POST /links/api-token` on (a stub in 0.1.0) and serves `api.jwe` |
| `HDS_ENV` | no | `dev`, `prod`: names the telemetry service `hds-<env>-shl` unless `HDS_OTEL_SERVICE_NAME` is set |
| `HDS_OTEL_ENDPOINT`, `HDS_OTEL_SERVICE_NAME` | no | Aggregate OTLP metrics through `hds-observability-js`; off when unset |

A missing or malformed `SHL_KEYS` does not stop the process: it logs `SHL_KEYS_INVALID`, `/health` answers 503 and the
link routes answer 503, so monitoring sees it. Every other misconfiguration stops the start.

## Security notes

- **The link id is the capability**, the passcode (when set) a second factor. A recipient holds the id, never `T`, so
  cannot reach the Pryv API around the passcode; and `T` opens no health data anyway, only the link record and its
  ciphertext.
- **Keys.** Each kid's secret is split with HKDF-SHA256 into three keys: the token key (`T = HMAC(K_tok,
  username|id)`), the location key (signs file locations) and the passcode key (the pepper of the verifier). Every
  comparison of a secret value is constant-time.
- **One answer for every refused link.** Unknown account, account on another core, unknown or revoked link, expired,
  locked, bad or expired location: the same 404 body, never cached, never logged with its reason. An account host
  that does not exist (DNS `ENOTFOUND`) is such a refusal; a core that cannot be reached (timeout, temporary DNS
  failure, connection error, 5xx) is a 503.
- **The record must match its access**: type `health-link/shl-v1`, on the `health-links` stream, and its `accessId`
  equal to the id of the access that points at it.
- **Passcode.** At least 6 characters. The verifier is `HMAC(K_pass, PBKDF2-SHA256(passcode, salt, 100000))` with a
  salt chosen by hds-shl, so whoever reads a record cannot test guesses offline. A link has a lifetime budget of wrong
  passcodes (10 by default, set by the record's `attempts`): a wrong passcode is written as a decrement **before** the
  401 is answered, under a per-link lock, so parallel guesses lose no decrement; at 0 the link answers 404 for good.
  A request without a passcode spends nothing.
- **Locations** live 600 s and are signed over username, id, file name, kid and expiry; each use re-checks the link.
- **What hds-shl writes** to the record: the attempts left and the last opening (count, time, the recipient name the
  viewer sent, control and format characters removed, 80 characters at most; a name empty after cleaning is a 400).
  The opening is written on every successful open of a passcode link, before the manifest is answered (no write, no
  manifest); for a link without passcode, at most once a minute, best effort. It always writes back the whole content
  it read.
- **Expiry**: the earlier of the record's `exp` and the access's `expires` wins.
- **Rate limits** (per 10 minutes): 120 manifest, file and `/links*` calls per client address; 30 per resolved link
  (an unknown id is never a key); 20 `/links` and 20 `/links/passcode` calls per account. Tables hold 10,000 keys at
  most. An IPv6 client is keyed by its /64 prefix. The per-link count of the file route starts once the record passed
  every check. Beyond: 429 with `Retry-After`.
- **One process.** The passcode lock is in memory, so hds-shl refuses to start while another live instance holds the
  lock file in `SHL_LOCK_DIR`. The file carries a random nonce, re-read by a heartbeat every 10 s: a process that finds
  the file removed or taken by another instance exits. Run one container per core, with a host directory mounted at
  `SHL_LOCK_DIR`, the platform's zero-downtime deploy checks off (the old container stops before the new one starts),
  and **never a fixed container hostname** (the same-host check reads the hostname).
- **HTTP hygiene.** Every answer carries `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`; a request
  body above 16 KB is answered 413 at once and the connection dropped; requests time out after 15 s (headers 10 s).
- **Logs and telemetry** carry route patterns and codes only (`SHL_CORE_UNREACHABLE`, `SHL_KEYS_INVALID`,
  `SHL_EXCHANGE_REFUSED`, `SHL_PASSCODE_LOCKOUT`, `SHL_CANARY_FAILED`): never a username, id, recipient, passcode or
  token. Telemetry also counts `SHL_PASSCODE_WRONG` (every wrong passcode guess) and `SHL_RATE_LIMITED` (every 429),
  the counters to alert on for brute force and scraping. An unexpected failure logs a fixed `INTERNAL on <method>`. Outgoing calls never follow a redirect and time out
  after 5 s.

## Development

Node 24 (TypeScript run by Node's type stripping, no build step).

```sh
npm install
npm run lint
npm run typecheck
npm test          # offline: a fake core is started on a local port
```

Run locally:

```sh
SHL_LOCK_DIR=/tmp/hds-shl PUBLIC_ORIGIN=http://localhost:4451 \
API_ENDPOINT_TEMPLATE='https://demo.datasafe.dev/{username}/' CORE_URL=https://demo.datasafe.dev/reg \
SHL_KEYS="{\"k1\":\"$(node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))")\"}" \
npm start
```

## License

[BSD-3-Clause](LICENSE)
