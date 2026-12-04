// Fetches the x509-limbo corpus pinned by Go go1.27.4
// (src/crypto/internal/cryptotest/x509limbo/schemaversion.go) and checks its hash.
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';

export const LIMBO_COMMIT = 'feb7caccc1af'; // v0.0.0-20260522003327-feb7caccc1af
export const LIMBO_SHA256 = '7ff481cd3a6697c55d5cf27db0a8c8127d67b2460ccb4b3a3af9d90b21c0e5d3';
const URL_ = `https://raw.githubusercontent.com/C2SP/x509-limbo/${LIMBO_COMMIT}/limbo.json`;
export const CACHE = new URL('../../.cache/limbo.json', import.meta.url);

export async function limboPath(): Promise<URL> {
  if (!existsSync(CACHE)) {
    if (process.env.LIMBO_OFFLINE) throw new Error('limbo.json is not cached and LIMBO_OFFLINE is set');
    const res = await fetch(URL_);
    if (!res.ok) throw new Error(`fetch ${URL_}: ${res.status}`);
    mkdirSync(new URL('.', CACHE), { recursive: true });
    writeFileSync(CACHE, Buffer.from(await res.arrayBuffer()));
  }
  const got = createHash('sha256').update(readFileSync(CACHE)).digest('hex');
  if (got !== LIMBO_SHA256) throw new Error(`limbo.json sha256 mismatch: ${got}`);
  return CACHE;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  console.log((await limboPath()).pathname);
}
