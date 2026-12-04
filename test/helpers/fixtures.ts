import { existsSync, readFileSync } from 'node:fs';

const DIR = new URL('../fixtures/', import.meta.url);

export interface FixtureCase {
  name: string;
  description: string;
  bundle: string[];
  leaf: string;
  intermediates: string[] | null;
  hostname: string;
  time: string;
  expect: string;
  goOk: boolean;
  goError?: string;
}

export const fixtures: { verifyTime: string; go: string; cases: FixtureCase[] } = JSON.parse(
  readFileSync(new URL('cases.json', DIR), 'utf8'),
);

/** PEM text for generated certificates, DER bytes for raw (tampered/malformed) blobs. */
export function cert(name: string): string | Buffer {
  const pem = new URL(`certs/${name}.pem`, DIR);
  if (existsSync(pem)) return readFileSync(pem, 'utf8');
  return readFileSync(new URL(`certs/${name}.der`, DIR));
}

export function pem(name: string): string {
  const c = cert(name);
  if (typeof c !== 'string') throw new Error(`${name} is not a PEM fixture`);
  return c;
}

export function bundle(names: string[]): string {
  return names.map(pem).join('');
}

export const VERIFY_TIME = new Date(fixtures.verifyTime);
