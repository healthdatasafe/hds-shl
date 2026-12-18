/**
 * Adapter self-description (Pryv adapter contract § 3), served at `GET <base>/manifest.json`.
 */
import { version } from './index.ts';

export interface AdapterManifest {
  name: string;
  type: string;
  version: string;
  title: string;
  description: string;
  useCases: string[];
  auth: string[];
  standards: string[];
  platformBase: string;
}

export function buildManifest (publicBase: string): AdapterManifest {
  return {
    name: 'hds-shl',
    type: 'shl',
    version,
    title: 'HDS SMART Health Links',
    description: 'Serves the manifest and the encrypted files of SMART Health Links a patient made; never holds the decryption key.',
    useCases: ['smart-health-link'],
    auth: ['capability'],
    standards: ['SMART-Health-Links-1.0.0'],
    platformBase: publicBase.replace(/\/+$/, '') + '/'
  };
}
