// Copies the backend's DEV handshake signing PUBLIC key into .env.local as VITE_SIGNING_PUBLIC_KEYS.
// The backend writes it to .secrets/signing-public-key.txt on its first start.
// Usage: npm run sync-key [-- /path/to/b2b-secure-api]
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

const backendDir = resolve(process.argv[2] || process.env.BACKEND_DIR || '../b2b-secure-api');
const keyFile = resolve(backendDir, '.secrets/signing-public-key.txt');
if (!existsSync(keyFile)) {
  console.error(`Not found: ${keyFile}\nStart the backend once (mvn spring-boot:run) so it generates its dev keys.`);
  process.exit(1);
}
const key = readFileSync(keyFile, 'utf8').trim();
writeFileSync('.env.local', `VITE_SIGNING_PUBLIC_KEYS=${key}\n`);
console.log(`Wrote .env.local with the signing public key from ${keyFile}`);
