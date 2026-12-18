/**
 * Aggregate, allow-list telemetry through `hds-observability-js`: route patterns and error codes only, never a
 * username, a link id, a recipient, a passcode or a token. Enabled when `HDS_OTEL_ENDPOINT` is set; otherwise a no-op.
 * No vendor agent.
 */
import os from 'node:os';
import { createObservability, otlpExporter } from 'hds-observability-js';
import type { Observability, StatusClass } from 'hds-observability-js';
import { ERROR_CODES, ROUTES } from './shl.ts';
import type { ErrorCode, Route } from './shl.ts';
import { version } from './index.ts';

export type ShlObservability = Observability<Route, ErrorCode>;

export function statusClassOf (status: number): StatusClass {
  const c = Math.floor(status / 100);
  return c >= 2 && c <= 5 ? `${c}xx` as StatusClass : 'error';
}

const sanitize = (v: string): string => v.replace(/[^A-Za-z0-9._:-]/g, '-').replace(/^[^A-Za-z0-9]/, 'x').slice(0, 64) || 'unknown';

export function observabilityFromEnv (env: NodeJS.ProcessEnv, log: (msg: string) => void): ShlObservability | null {
  const endpoint = env.HDS_OTEL_ENDPOINT;
  if (endpoint == null || endpoint === '') {
    log('observability disabled: no HDS_OTEL_ENDPOINT');
    return null;
  }
  const serviceName = env.HDS_OTEL_SERVICE_NAME ?? `hds-${env.HDS_ENV ?? 'dev'}-shl`;
  const url = endpoint.endsWith('/v1/metrics') ? endpoint : endpoint.replace(/\/+$/, '') + '/v1/metrics';
  // The origin only: an endpoint URL may carry a credential in its path or query.
  log(`observability enabled: service=${sanitize(serviceName)} endpoint=${URL.canParse(url) ? new URL(url).origin : 'unparsable'}`);
  return createObservability({
    service: { name: sanitize(serviceName), version: sanitize(version), instance: sanitize(os.hostname() || String(process.pid)) },
    methods: ROUTES,
    errorCodes: ERROR_CODES,
    exporter: otlpExporter({ endpoint: url }),
    onRefused: (reason, value) => log(`observability drop [${reason}]: ${value}`)
  });
}
