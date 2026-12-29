#!/usr/bin/env node
// Generates the test-only RSA keys the provider mocks of
// `skyoauth-scenarios` sign tokens with, into one JSON envelope
// (docs/testing/conformance-layout.md §1.3, "Token signing keys").
//
//   node scripts/ci/gen-oidc-test-keys.mjs [--out PATH]
//
// PATH defaults to tests/conformance/fixtures/_oidc/oidc.test-key.json, the
// committed file. Needs Node (>=20) only. Every run makes new keys, so the
// committed file is authoritative and a re-run replaces the whole set.

import { generateKeyPairSync } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const OUT = join(ROOT, 'tests/conformance/fixtures/_oidc/oidc.test-key.json');

// `signing` is a mock's default key; `rotation` and `unrelated` are the
// second keys of rotation and wrong-key cases (`rotation` is of another
// size, so a test can tell it from `signing` by the size alone).
const KEYS = [
  ['signing', 2048],
  ['rotation', 3072],
  ['unrelated', 2048],
];

const args = process.argv.slice(2);
if (args.length !== 0 && !(args.length === 2 && args[0] === '--out')) {
  console.error('usage: node scripts/ci/gen-oidc-test-keys.mjs [--out PATH]');
  process.exit(2);
}
const out = args.length === 2 ? resolve(args[1]) : OUT;

const envelope = {
  fixture_version: 1,
  kind: 'token_signing_test_keys',
  description: 'TEST-ONLY RSA keys the provider mocks sign tokens with. Never use them anywhere else.',
  generator: 'scripts/ci/gen-oidc-test-keys.mjs',
  keys: KEYS.map(([name, bits]) => ({
    name,
    bits,
    private_key: generateKeyPairSync('rsa', {
      modulusLength: bits,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    }).privateKey,
  })),
};
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, `${JSON.stringify(envelope, null, 2)}\n`);
