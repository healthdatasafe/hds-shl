/**
 * hds-shl: package metadata. The server is `server.ts`; the request handler `shl.ts`.
 */
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const pkg = require('../package.json') as { name: string, version: string };

export const name: string = pkg.name;
export const version: string = pkg.version;
