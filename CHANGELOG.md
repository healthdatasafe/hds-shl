# Changelog

## [Unreleased]

## [0.1.2] - 2026-12-21

### Added

- `POST /links` and `/links/passcode` also accept a **link-making app's access** (plan 133 Part D v2, the
  `fhir-share` app): an `app` access of the account created under an app id in `SHL_LINK_APPS` (new, default
  `fhir-share`) whose permissions are exactly `contribute` on `health-links` (the core's `:_…` entries aside), read on
  every call so an access widened later is refused. The personal token works as before; manifests and files are
  unchanged (a link made by the app reads the same).

## [0.1.1] - 2026-12-18

### Added

- Telemetry code `SHL_PASSCODE_WRONG`, counted on every wrong passcode guess (the one that reaches 0 included, beside
  `SHL_PASSCODE_LOCKOUT`), and `SHL_RATE_LIMITED`, counted on every 429: the counters an alert watches for brute
  force and scraping.

### Changed

- The 429 code is `SHL_RATE_LIMITED` (was `RATE_LIMITED`).
- README: `CORE_URL` is where `/service/info` answers (`<host>/reg` on a dnsLess core, the region host on a DNS core).

## [0.1.0] - 2026-12-18

First release: a SMART Health Links sidecar for a Pryv core.

### Added

- `POST /links`: a new link id and its Pryv token, for the account's own personal token.
- `POST /links/passcode`: a passcode verifier (server salt, PBKDF2-SHA256 100,000, HMAC pepper); a body carrying a
  salt or anything but `username` and `passcode` is refused.
- `POST /<username>/<id>`: the SHL manifest (`status: "finalized"`, `files` with `location` and, within
  `embeddedLengthMax`, `embedded`); passcode with a lifetime budget kept in the link record, checked under a per-link
  lock; the link's opening (count, time, recipient) recorded at most once a minute.
- `GET /<username>/<id>/f/<name>`: a link file by a signed location valid 600 s, re-checking the link.
- One 404 body for every refused link; `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` on every
  answer; only compact JWE bytes are served, `api.jwe` only with `SHL_API_ACCESS=true`.
- Rate limits per client address, per resolved link and per account, in bounded tables.
- `GET /health`, `GET /health/canary` (a configured canary link resolved end to end), `GET /status`,
  `GET /manifest.json` (adapter type `shl`).
- Single instance per lock directory.
- `POST /links/api-token`: off by default (404); with `SHL_API_ACCESS=true` a stub answering 409 until the core
  supports the exchange.
- Aggregate telemetry through `hds-observability-js` (route patterns and error codes only).
