#!/usr/bin/env node
// Generates the TLS test fixtures: a fresh set of test-only CAs, leaves,
// keys and hand-made key files, with the openssl command line tool, into
// one JSON envelope (docs/testing/conformance-layout.md §1.3, "TLS test
// certificates").
//
//   node scripts/ci/gen-tls-fixtures.mjs [--out PATH]
//
// PATH defaults to tests/conformance/fixtures/_tls/tls.test-key.json, the
// committed file. Needs Node (>=20) and OpenSSL 3 (`openssl ca` with
// -startdate/-enddate, `openssl x509 -dateopt`), no network, and, for the
// ML-DSA entries, python3 with exactly `cryptography==50.0.1`.
//
// The ML-DSA entries (every entry with an ML-DSA key, and every entry an
// ML-DSA CA issues: PYTHON below) are made by scripts/ci/gen-tls-mldsa.py
// with the Python `cryptography` library, because openssl 3.0 can neither
// make nor verify ML-DSA keys and signatures. This script runs it once with
// python3 after the openssl entries, giving it the paths of the
// openssl-made CAs it needs (client_ca's and server_ca's key and
// certificate files in its temporary directory) and each entry's name,
// subject, serial, window, key algorithm, issuer and extensions as JSON on
// stdin; it answers with the certificates and private keys as JSON, after
// checking each certificate it made (the signature against the issuer, the
// key match, the extension profile of the openssl-made ones).
// `cryptography==50.0.1` is a GENERATOR-only requirement: CI never
// installs it or runs the Python step (CI reads the committed file, the
// source of truth). Without python3 or that exact module this script fails
// before it makes anything, with a message naming the requirement; it
// never skips the ML-DSA entries.
//
// What is and is not reproducible. Every run makes new private keys
// (`openssl genpkey`) and new signatures (ECDSA signatures use a random
// nonce; an RSA CA's are new because its key is), so no two runs give the
// same bytes, and the encrypted key file has a random salt and IV. Fixed
// by this script,
// and so equal on every run: the names, subjects, serial numbers, validity
// windows, extensions, key algorithms and sizes, the hand-made key files'
// forms, the order of everything in the envelope, and the envelope's text
// apart from the PEM bodies and openssl_version. The committed file is
// therefore authoritative; a re-run is a regeneration of the whole set
// (tests read only the committed file, never a fresh one), and
// scripts/ci/check-tls-fixtures.mjs checks the committed file's documented
// properties with openssl, never its bytes. To review a regeneration,
// compare the envelopes with the PEM values masked: only those and
// openssl_version may differ.
//
// No CA private key is kept: a change to the set regenerates all of it.

import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const OUT = join(ROOT, 'tests/conformance/fixtures/_tls/tls.test-key.json');
export const MLDSA_SCRIPT = join(ROOT, 'scripts/ci/gen-tls-mldsa.py');
export const MLDSA_REQUIREMENT = 'cryptography==50.0.1';

const SENTINEL_SAN = 'redaction-sentinel-5f0c2e9a.skyoauth.invalid';
const GOOD = ['2026-01-01T00:00:00Z', '2126-01-01T00:00:00Z'];
const EXPIRED = ['2026-01-01T00:00:00Z', '2026-02-01T00:00:00Z'];
const NOT_YET_VALID = ['2125-01-01T00:00:00Z', '2126-01-01T00:00:00Z'];
const LOCALHOST = ['DNS:localhost', 'IP:127.0.0.1', 'IP:::1'];
// A fixed test password of the encrypted key file (it is not a secret: it
// protects a test key that sits beside it in the same file).
const PASSWORD = 'skyoauth-tls-test-key-password';

const KEYGEN = {
  'P-256': ['-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-pkeyopt', 'ec_param_enc:named_curve'],
  'P-384': ['-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-384', '-pkeyopt', 'ec_param_enc:named_curve'],
  'P-521': ['-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-521', '-pkeyopt', 'ec_param_enc:named_curve'],
  Ed25519: ['-algorithm', 'ED25519'],
  'RSA-2048': ['-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048'],
  'RSA-8192': ['-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:8192'],
};

const serverOk = [{ ca: 'server_ca', purpose: 'sslserver', result: 'ok' }];
const clientVerify = [
  { ca: 'client_ca', purpose: 'sslclient', result: 'ok' },
  { ca: 'server_ca', purpose: 'sslclient', result: 'untrusted' },
  { ca: 'client_ca', purpose: 'sslserver', result: 'unsuitable_purpose' },
];

// A client leaf under a CA other than client_ca: verifies under that CA
// only.
const underOnly = (ca) => [
  { ca, purpose: 'sslclient', result: 'ok' },
  { ca: 'client_ca', purpose: 'sslclient', result: 'untrusted' },
];

// The set, in envelope order. A CA is self-signed unless it names an
// `issuer`, P-256 unless it names an `alg`, pathlen:0 unless it names a
// `pathlen`; `key` names an earlier CA whose key it reuses (the two
// certificates of a cross-certified intermediate); `alsoVerify` adds verify
// rows to the one against its issuer. A leaf whose `copyOf` names an
// earlier leaf is that leaf's certificate with a new key of the same
// algorithm (the mismatched pair).
const CAS = [
  { name: 'server_ca', cn: 'skyoauth TEST-ONLY server CA', serial: '1001', description: 'The CA of every server leaf but server_unrelated_ca: the trust anchor a TLS client under test is given (D6 SKYOAUTH_AUDIT_SINK_CA_FILE, #238 --ca).' },
  { name: 'client_ca', cn: 'skyoauth TEST-ONLY client CA', serial: '1002', description: 'The CA of the client leaves but those under the other client CAs below: the anchor a test acceptor that requires a client certificate trusts.' },
  { name: 'unrelated_ca', cn: 'skyoauth TEST-ONLY unrelated CA', serial: '1003', description: 'A CA no test trusts by default; it issues only server_unrelated_ca and client_unrelated_ca (the wrong-CA cases).' },
  { name: 'client_ca_2', cn: 'skyoauth TEST-ONLY client CA 2', serial: '1004', description: 'A second client CA, issuing only client_ca2_ed25519: a trust anchor bundle that holds two client CAs, and the mismatch case of a client under a CA its listener does not trust (S7b admin listener).' },
  { name: 'client_ca_rsa', cn: 'skyoauth TEST-ONLY client CA RSA', serial: '1005', alg: 'RSA-2048', description: 'A client CA with an RSA 2048 key, issuing client_rsa_ca_ed25519 and client_rsa_ca_p256: an RSA signature on an accepted client leaf (the positive interop test of S7b-3).' },
  { name: 'client_ca_p384', cn: 'skyoauth TEST-ONLY client CA P-384', serial: '1006', alg: 'P-384', description: 'A client CA with a P-384 key, issuing client_p384_ca_ed25519 and client_p384_ca_p256: a P-384 signature on an accepted client leaf (the positive interop test of S7b-3).' },
  { name: 'cross_root_a', cn: 'skyoauth TEST-ONLY cross root A', serial: '1007', pathlen: 1, description: 'The first root of the cross-certified chain (pathlen:1): it certifies client_cross_ca, so client_cross_leaf verifies under it through that intermediate (S7b, Q13).' },
  { name: 'cross_root_b', cn: 'skyoauth TEST-ONLY cross root B', serial: '1008', pathlen: 1, description: 'The second root of the cross-certified chain (pathlen:1): it certifies client_cross_ca_by_b, so the same client_cross_leaf verifies under it too (S7b, Q13).' },
  { name: 'client_cross_ca', cn: 'skyoauth TEST-ONLY client cross CA', serial: '1009', issuer: 'cross_root_a', alsoVerify: [{ ca: 'cross_root_b', purpose: 'any', result: 'untrusted' }], description: 'The cross-certified intermediate as cross_root_a certifies it (not self-signed, pathlen:0); it issues client_cross_leaf. Same subject and key as client_cross_ca_by_b, another issuer and serial (S7b, Q13: one client chain verifies under two references).' },
  { name: 'client_cross_ca_by_b', cn: 'skyoauth TEST-ONLY client cross CA', serial: '1010', issuer: 'cross_root_b', key: 'client_cross_ca', alsoVerify: [{ ca: 'cross_root_a', purpose: 'any', result: 'untrusted' }], description: "The same intermediate as cross_root_b certifies it: client_cross_ca's subject and key, issued by cross_root_b with its own serial (not self-signed, pathlen:0). It issues nothing itself; client_cross_leaf chains through it because the key is the same (S7b, Q13)." },
  { name: 'client_ca_mldsa65', cn: 'skyoauth TEST-ONLY client CA ML-DSA-65', serial: '1011', alg: 'ML-DSA-65', description: 'A self-signed client CA with an ML-DSA-65 key (pathlen:0), issuing only client_ed25519_mldsa_ca: the ML-DSA CA signature on a client chain, which the admin listener refuses (S7b, Q12). Made by the Python step; openssl 3.0 cannot verify it, so verify is empty and the checker checks its structure.' },
];
const LEAVES = [
  { name: 'server_localhost', role: 'server', cn: 'skyoauth TEST-ONLY server localhost', serial: '2001', alg: 'P-256', description: 'The good server leaf: DNS localhost and IP 127.0.0.1 and ::1, serverAuth.', verify: [...serverOk, { ca: 'unrelated_ca', purpose: 'sslserver', result: 'untrusted' }, { ca: 'server_ca', purpose: 'sslclient', result: 'unsuitable_purpose' }] },
  { name: 'server_localhost_ed25519', role: 'server', cn: 'skyoauth TEST-ONLY server localhost Ed25519', serial: '2002', alg: 'Ed25519', description: 'The good server leaf with an Ed25519 key.', verify: serverOk },
  { name: 'server_sentinel', role: 'server', cn: SENTINEL_SAN, serial: '2003', alg: 'P-256', san: [`DNS:${SENTINEL_SAN}`], description: `The redaction case (D6 "Redaction"): its only name, SAN and CN, is the sentinel ${SENTINEL_SAN} (the reserved .invalid TLD, RFC 6761), so a client that connects with any other server name fails on the name, and the sentinel must appear in no Display, Debug or log line.`, verify: serverOk },
  { name: 'server_wrong_name', role: 'server', cn: 'wrong-name.skyoauth.invalid', serial: '2004', alg: 'P-256', san: ['DNS:wrong-name.skyoauth.invalid'], description: 'The wrong-name case: chains to server_ca, but carries neither localhost nor an IP address.', verify: serverOk },
  { name: 'server_unrelated_ca', role: 'server', issuer: 'unrelated_ca', cn: 'skyoauth TEST-ONLY server localhost (unrelated CA)', serial: '2005', alg: 'P-256', description: 'The wrong-CA case: the names of server_localhost, issued by unrelated_ca.', verify: [{ ca: 'server_ca', purpose: 'sslserver', result: 'untrusted' }, { ca: 'unrelated_ca', purpose: 'sslserver', result: 'ok' }] },
  { name: 'server_cn_only', role: 'server', cn: 'localhost', serial: '2006', alg: 'P-256', san: null, description: 'CN localhost and no subjectAltName extension: a client that falls back to the CN would accept it; rustls (webpki) checks SANs only and refuses the name.', verify: serverOk },
  { name: 'server_expired', role: 'server', cn: 'skyoauth TEST-ONLY server localhost (expired)', serial: '2007', alg: 'P-256', window: EXPIRED, description: 'server_localhost, expired at the clock (2026-01-01 to 2026-02-01).', verify: [{ ca: 'server_ca', purpose: 'sslserver', result: 'expired' }] },
  { name: 'server_not_yet_valid', role: 'server', cn: 'skyoauth TEST-ONLY server localhost (not yet valid)', serial: '2008', alg: 'P-256', window: NOT_YET_VALID, description: 'server_localhost, not yet valid at the clock (2125-01-01 to 2126-01-01).', verify: [{ ca: 'server_ca', purpose: 'sslserver', result: 'not_yet_valid' }] },
  { name: 'server_localhost_p521', role: 'server', cn: 'skyoauth TEST-ONLY server localhost P-521', serial: '2009', alg: 'P-521', description: 'The good server leaf with a P-521 key (the aws-lc-rs provider offers a P-521 signature scheme; ring did not).', verify: serverOk },
  { name: 'client_ed25519', role: 'client', cn: 'skyoauth TEST-ONLY operator client Ed25519', serial: '3001', alg: 'Ed25519', description: 'The good client leaf (clientAuth, no SAN), Ed25519: an accepted key form of #238 key loading step 4.', verify: clientVerify },
  { name: 'client_p256', role: 'client', cn: 'skyoauth TEST-ONLY operator client P-256', serial: '3002', alg: 'P-256', description: 'The good client leaf with a P-256 key: the other accepted key form of #238 key loading step 4.', verify: clientVerify },
  { name: 'client_p384', role: 'client', cn: 'skyoauth TEST-ONLY operator client P-384', serial: '3003', alg: 'P-384', description: 'A client leaf with a P-384 key and its matching key: refused only by the byte comparison of #238 key loading step 4 (any_ecdsa_type loads it, keys_match passes).', verify: clientVerify },
  { name: 'client_rsa2048', role: 'client', cn: 'skyoauth TEST-ONLY operator client RSA', serial: '3004', alg: 'RSA-2048', description: 'A client leaf with an RSA 2048 key (PKCS#8) and its matching key: refused by #238 key loading step 4.', verify: clientVerify },
  { name: 'client_p521', role: 'client', cn: 'skyoauth TEST-ONLY operator client P-521', serial: '3005', alg: 'P-521', description: 'A client leaf with a P-521 key and its matching key: a key form the audit sink client certificate accepts under the aws-lc-rs provider.', verify: clientVerify },
  { name: 'client_ed25519_mismatched_key', copyOf: 'client_ed25519', description: "client_ed25519's certificate with another Ed25519 key (generated alone, certified nowhere): the key that does not match its certificate (#238 key loading step 5, keys_match)." },
  { name: 'client_expired', role: 'client', cn: 'skyoauth TEST-ONLY operator client Ed25519 (expired)', serial: '3006', alg: 'Ed25519', window: EXPIRED, description: 'client_ed25519, expired at the clock (2026-01-01 to 2026-02-01): the expired client certificate the admin listener refuses in the handshake (S7b-3).', verify: [{ ca: 'client_ca', purpose: 'sslclient', result: 'expired' }] },
  { name: 'client_unrelated_ca', role: 'client', issuer: 'unrelated_ca', cn: 'skyoauth TEST-ONLY operator client Ed25519 (unrelated CA)', serial: '3007', alg: 'Ed25519', description: 'A good Ed25519 client leaf issued by unrelated_ca: a client under no configured bundle (S7b-3).', verify: underOnly('unrelated_ca') },
  { name: 'client_ca2_ed25519', role: 'client', issuer: 'client_ca_2', cn: 'skyoauth TEST-ONLY operator client Ed25519 (client CA 2)', serial: '3008', alg: 'Ed25519', description: 'A good Ed25519 client leaf issued by client_ca_2: accepted under a bundle that holds client_ca_2, refused under one that holds client_ca alone (S7b admin listener, the two-CA bundle and mismatch cases).', verify: underOnly('client_ca_2') },
  { name: 'client_rsa_ca_ed25519', role: 'client', issuer: 'client_ca_rsa', cn: 'skyoauth TEST-ONLY operator client Ed25519 (RSA CA)', serial: '3009', alg: 'Ed25519', description: 'A good Ed25519 client leaf signed by the RSA client CA client_ca_rsa (the positive interop test of S7b-3).', verify: underOnly('client_ca_rsa') },
  { name: 'client_rsa_ca_p256', role: 'client', issuer: 'client_ca_rsa', cn: 'skyoauth TEST-ONLY operator client P-256 (RSA CA)', serial: '3010', alg: 'P-256', description: 'A good P-256 client leaf signed by the RSA client CA client_ca_rsa (the positive interop test of S7b-3).', verify: underOnly('client_ca_rsa') },
  { name: 'client_p384_ca_ed25519', role: 'client', issuer: 'client_ca_p384', cn: 'skyoauth TEST-ONLY operator client Ed25519 (P-384 CA)', serial: '3011', alg: 'Ed25519', description: 'A good Ed25519 client leaf signed by the P-384 client CA client_ca_p384 (the positive interop test of S7b-3).', verify: underOnly('client_ca_p384') },
  { name: 'client_p384_ca_p256', role: 'client', issuer: 'client_ca_p384', cn: 'skyoauth TEST-ONLY operator client P-256 (P-384 CA)', serial: '3012', alg: 'P-256', description: 'A good P-256 client leaf signed by the P-384 client CA client_ca_p384 (the positive interop test of S7b-3).', verify: underOnly('client_ca_p384') },
  {
    name: 'client_cross_leaf',
    role: 'client',
    issuer: 'client_cross_ca',
    cn: 'skyoauth TEST-ONLY operator client Ed25519 (cross-certified)',
    serial: '3013',
    alg: 'Ed25519',
    description: 'A good Ed25519 client leaf issued by the cross-certified intermediate: it verifies under cross_root_a through client_cross_ca and under cross_root_b through client_cross_ca_by_b, so one client chain verifies under two references (S7b, Q13); under cross_root_a alone, without the intermediate, it does not verify.',
    verify: [
      { ca: 'cross_root_a', via: 'client_cross_ca', purpose: 'sslclient', result: 'ok' },
      { ca: 'cross_root_b', via: 'client_cross_ca_by_b', purpose: 'sslclient', result: 'ok' },
      { ca: 'cross_root_a', purpose: 'sslclient', result: 'untrusted' },
      { ca: 'client_ca', purpose: 'sslclient', result: 'untrusted' },
    ],
  },
  { name: 'client_rsa8192', role: 'client', cn: 'skyoauth TEST-ONLY operator client RSA 8192', serial: '3014', alg: 'RSA-8192', description: 'A client leaf with an RSA 8192 key and its matching key: the large-key case of the admin listener (S7b), a key larger than any family it accepts.', verify: clientVerify },
  { name: 'server_localhost_rsa8192', role: 'server', cn: 'skyoauth TEST-ONLY server localhost RSA 8192', serial: '2010', alg: 'RSA-8192', description: 'The names of server_localhost with an RSA 8192 key: the large-key server case (S7b).', verify: serverOk },
  { name: 'client_mldsa44', role: 'client', cn: 'skyoauth TEST-ONLY operator client ML-DSA-44', serial: '3015', alg: 'ML-DSA-44', description: 'A client leaf under client_ca with an ML-DSA-44 key and its matching key: the audit sink client key check refuses or pins ML-DSA client keys (#356), and the admin listener refuses an ML-DSA leaf (S7b, Q12). Made by the Python step; openssl 3.0 cannot verify it, so verify is empty and the checker checks its structure.', verify: [] },
  { name: 'client_mldsa65', role: 'client', cn: 'skyoauth TEST-ONLY operator client ML-DSA-65', serial: '3016', alg: 'ML-DSA-65', description: 'client_mldsa44 with an ML-DSA-65 key: the ML-DSA client key refusals (#356; S7b, Q12). Made by the Python step; openssl 3.0 cannot verify it, so verify is empty and the checker checks its structure.', verify: [] },
  { name: 'client_mldsa87', role: 'client', cn: 'skyoauth TEST-ONLY operator client ML-DSA-87', serial: '3017', alg: 'ML-DSA-87', description: 'client_mldsa44 with an ML-DSA-87 key: the ML-DSA client key refusals (#356; S7b, Q12). Made by the Python step; openssl 3.0 cannot verify it, so verify is empty and the checker checks its structure.', verify: [] },
  { name: 'client_ed25519_mldsa_ca', role: 'client', issuer: 'client_ca_mldsa65', cn: 'skyoauth TEST-ONLY operator client Ed25519 (ML-DSA-65 CA)', serial: '3018', alg: 'Ed25519', description: 'An Ed25519 client leaf issued by client_ca_mldsa65, so its certificate signature is ML-DSA-65: the ML-DSA CA signature on a client chain, which the admin listener refuses (S7b, Q12). Made by the Python step; openssl 3.0 cannot verify it, so verify is empty and the checker checks its structure.', verify: [] },
  { name: 'server_localhost_mldsa65', role: 'server', cn: 'skyoauth TEST-ONLY server localhost ML-DSA-65', serial: '2011', alg: 'ML-DSA-65', description: "The names of server_localhost with an ML-DSA-65 key, issued by server_ca: the ML-DSA server key the admin listener's key loader refuses at start (S7b, Q12). Made by the Python step; openssl 3.0 cannot verify it, so verify is empty and the checker checks its structure.", verify: [] },
];

// The entries the Python step makes: those with an ML-DSA key, and those
// an entry it makes issues (the ML-DSA CA's leaf).
const isMldsa = (alg) => alg.startsWith('ML-DSA');
const PYTHON = new Set();
for (const e of [...CAS, ...LEAVES]) if (e.alg && (isMldsa(e.alg) || PYTHON.has(e.issuer))) PYTHON.add(e.name);

function run(args, { cwd, input } = {}) {
  const r = spawnSync('openssl', args, { cwd, input, encoding: 'utf8' });
  if (r.error) throw new Error(`openssl ${args[0]}: ${r.error.message}`);
  if (r.status !== 0) throw new Error(`openssl ${args.join(' ')} exited ${r.status}:\n${r.stderr}`);
  return r.stdout;
}

const asn1Time = (iso) => iso.replace(/[-:T]/g, '');

const requirementMessage = (python, why) =>
  `the ML-DSA entries need ${python} with ${MLDSA_REQUIREMENT} (a GENERATOR-only requirement, never installed or run by CI; see scripts/ci/gen-tls-mldsa.py): ${why}`;

function python(args, input, py) {
  const r = spawnSync(py, [MLDSA_SCRIPT, ...args], { input, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  if (r.error) throw new Error(requirementMessage(py, r.error.code === 'ENOENT' ? `${py} is not on PATH` : r.error.message));
  return r;
}

// Fails unless `py` has the pinned cryptography with its ML-DSA module.
export function checkMldsaRequirement({ python: py = 'python3' } = {}) {
  const r = python(['--check'], '', py);
  if (r.status !== 0) throw new Error(requirementMessage(py, r.stderr.trim() || `exit ${r.status}`));
}

// The Python step: the request (issuers' key and certificate paths, the
// entries) in, { name: { certificate, private_key? } } out.
export function runMldsaStep(request, { python: py = 'python3' } = {}) {
  const r = python([], JSON.stringify(request), py);
  if (r.status !== 0) throw new Error(`scripts/ci/gen-tls-mldsa.py exited ${r.status}:\n${r.stderr}`);
  const out = JSON.parse(r.stdout);
  if (out.cryptography !== MLDSA_REQUIREMENT.split('==')[1]) throw new Error(`scripts/ci/gen-tls-mldsa.py ran cryptography ${out.cryptography}, not ${MLDSA_REQUIREMENT}`);
  return out.entries;
}

const CONFIG = `[ca]
default_ca = fixture_ca
[fixture_ca]
database = index.txt
new_certs_dir = .
serial = serial
default_md = sha256
policy = policy_cn
unique_subject = no
copy_extensions = none
email_in_dn = no
[policy_cn]
commonName = supplied
[req]
distinguished_name = dn
prompt = no
string_mask = utf8only
[dn]
CN = unused
`;

function extensions(kind, san, pathlen = 0) {
  const lines = [`[ext]`];
  if (kind === 'ca') lines.push(`basicConstraints = critical,CA:TRUE,pathlen:${pathlen}`, 'keyUsage = critical,keyCertSign,cRLSign');
  else {
    lines.push('basicConstraints = critical,CA:FALSE', 'keyUsage = critical,digitalSignature');
    lines.push(`extendedKeyUsage = ${kind === 'server' ? 'serverAuth' : 'clientAuth'}`);
  }
  if (san) lines.push(`subjectAltName = ${san.join(',')}`);
  lines.push('subjectKeyIdentifier = hash', 'authorityKeyIdentifier = keyid:always');
  return `${lines.join('\n')}\n`;
}

// `mldsa` replaces the Python step (the self-test gives the committed
// ML-DSA PEMs where python3 lacks the requirement); by default the
// requirement is checked first and gen-tls-mldsa.py runs.
export function generate({ mldsa = null } = {}) {
  const version = run(['version']).trim();
  if (!/^OpenSSL 3\./.test(version)) throw new Error(`needs OpenSSL 3, found ${version}`);
  if (!mldsa) {
    checkMldsaRequirement();
    mldsa = runMldsaStep;
  }
  const tmp = mkdtempSync(join(tmpdir(), 'gen-tls-fixtures-'));
  try {
    const cas = new Map();
    const newKey = (name, alg) => {
      const path = join(tmp, `${name}.key`);
      run(['genpkey', ...KEYGEN[alg], '-out', path]);
      return path;
    };
    // A CA's `openssl ca` directory, made before the CA is issued (a
    // self-signed CA is issued from its own).
    const caDir = (name) => {
      const dir = join(tmp, name);
      mkdirSync(dir);
      writeFileSync(join(dir, 'index.txt'), '');
      writeFileSync(join(dir, 'ca.cnf'), CONFIG);
    };
    // Issues a certificate with `openssl ca`; `ca` undefined self-signs.
    const issue = ({ name, cn, serial, window, kind, san, pathlen, keyPath, ca, selfAlg }) => {
      const dir = join(tmp, ca ? ca : name);
      writeFileSync(join(dir, 'serial'), `${serial}\n`);
      writeFileSync(join(dir, `${name}.ext`), extensions(kind, san, pathlen));
      const csr = join(tmp, `${name}.csr`);
      run(['req', '-new', '-config', join(dir, 'ca.cnf'), '-key', keyPath, '-subj', `/CN=${cn}`, '-utf8', '-out', csr]);
      const out = join(tmp, `${name}.crt`);
      const signer = ca ? ['-cert', cas.get(ca).certPath, '-keyfile', cas.get(ca).keyPath] : ['-selfsign', '-keyfile', keyPath];
      // A P-384 signing key signs with SHA-384 (ecdsa-with-SHA384, the pairing
      // of S7b's ECDSA_NISTP384_SHA384); every other key keeps the config's
      // sha256 (Ed25519 ignores it).
      const md = (ca ? cas.get(ca).alg : selfAlg) === 'P-384' ? ['-md', 'sha384'] : [];
      run(['ca', '-batch', '-config', join(dir, 'ca.cnf'), ...signer, ...md, '-in', csr, '-extfile', join(dir, `${name}.ext`), '-extensions', 'ext', '-startdate', asn1Time(window[0]), '-enddate', asn1Time(window[1]), '-notext', '-utf8', '-out', out], { cwd: dir });
      return readFileSync(out, 'utf8');
    };
    const certificates = [];
    // The Python step's request: the entries it makes, in envelope order,
    // and the openssl-made CAs that issue some of them.
    const request = { issuers: {}, entries: [] };
    const viaPython = (entry, fields) => {
      request.entries.push(fields);
      if (!PYTHON.has(fields.issuer) && fields.issuer !== fields.name) request.issuers[fields.issuer] = { key: cas.get(fields.issuer).keyPath, certificate: cas.get(fields.issuer).certPath };
      certificates.push(entry);
    };
    for (const c of CAS) {
      const alg = c.alg ?? 'P-256';
      const issuer = c.issuer ?? c.name;
      if (PYTHON.has(c.name)) {
        // verify is empty: openssl 3.0 cannot verify an ML-DSA certificate.
        const entry = { name: c.name, role: 'ca', description: c.description, issuer, subject: `CN=${c.cn}`, key_algorithm: alg, serial: c.serial, not_before: GOOD[0], not_after: GOOD[1], is_ca: true, san: null, eku: null, verify: [], certificate: null };
        viaPython(entry, { name: c.name, role: 'ca', cn: c.cn, serial: c.serial, not_before: GOOD[0], not_after: GOOD[1], key_algorithm: alg, issuer, pathlen: c.pathlen ?? 0, san: null, eku: null });
        continue;
      }
      // A reused key is the named CA's own file: the same key, not a copy.
      const keyPath = c.key ? cas.get(c.key).keyPath : newKey(c.name, alg);
      caDir(c.name);
      const certificate = issue({ ...c, window: GOOD, kind: 'ca', pathlen: c.pathlen ?? 0, keyPath, ca: c.issuer, selfAlg: alg });
      cas.set(c.name, { alg, keyPath, certPath: join(tmp, `${c.name}.crt`) });
      // A self-signed CA verifies against itself, a certified one against
      // its issuer (and, as `alsoVerify` says, not against another root).
      const verify = [{ ca: issuer, purpose: 'any', result: 'ok' }, ...(c.alsoVerify ?? [])];
      certificates.push({
        name: c.name,
        role: 'ca',
        description: c.description,
        issuer,
        subject: `CN=${c.cn}`,
        key_algorithm: alg,
        serial: c.serial,
        not_before: GOOD[0],
        not_after: GOOD[1],
        is_ca: true,
        san: null,
        eku: null,
        verify,
        certificate,
      });
    }
    const keys = new Map();
    for (const l of LEAVES) {
      if (l.copyOf) {
        // The mismatched pair: client_ed25519's certificate with another
        // Ed25519 key, so key loading step 4 passes and only keys_match
        // fails.
        const good = certificates.find((c) => c.name === l.copyOf);
        certificates.push({
          ...good,
          name: l.name,
          description: l.description,
          private_key: readFileSync(newKey(`${l.copyOf}_other`, good.key_algorithm), 'utf8'),
          key_matches_certificate: false,
        });
        continue;
      }
      const issuer = l.issuer ?? (l.role === 'server' ? 'server_ca' : 'client_ca');
      const window = l.window ?? GOOD;
      const san = l.san === undefined ? (l.role === 'server' ? LOCALHOST : null) : l.san;
      const eku = [l.role === 'server' ? 'serverAuth' : 'clientAuth'];
      if (PYTHON.has(l.name)) {
        const entry = { name: l.name, role: l.role, description: l.description, issuer, subject: `CN=${l.cn}`, key_algorithm: l.alg, serial: l.serial, not_before: window[0], not_after: window[1], is_ca: false, san, eku, verify: l.verify, certificate: null, private_key: null, key_matches_certificate: true };
        viaPython(entry, { name: l.name, role: l.role, cn: l.cn, serial: l.serial, not_before: window[0], not_after: window[1], key_algorithm: l.alg, issuer, pathlen: null, san, eku });
        continue;
      }
      const keyPath = newKey(l.name, l.alg);
      keys.set(l.name, keyPath);
      const certificate = issue({ name: l.name, cn: l.cn, serial: l.serial, window, kind: l.role, san, keyPath, ca: issuer });
      certificates.push({
        name: l.name,
        role: l.role,
        description: l.description,
        issuer,
        subject: `CN=${l.cn}`,
        key_algorithm: l.alg,
        serial: l.serial,
        not_before: window[0],
        not_after: window[1],
        is_ca: false,
        san,
        eku,
        verify: l.verify,
        certificate,
        private_key: readFileSync(keyPath, 'utf8'),
        key_matches_certificate: true,
      });
    }

    // The Python step, once, while the openssl CAs' files still exist.
    const made = mldsa(request);
    for (const e of request.entries) {
      const entry = certificates.find((c) => c.name === e.name);
      const pems = made[e.name];
      const want = e.role === 'ca' ? ['certificate'] : ['certificate', 'private_key'];
      if (!pems || Object.keys(pems).sort().join() !== want.join() || want.some((k) => typeof pems[k] !== 'string')) throw new Error(`the Python step gave no ${want.join(' and ')} for ${e.name}`);
      for (const k of want) entry[k] = pems[k];
    }
    if (Object.keys(made).length !== request.entries.length) throw new Error('the Python step gave entries it was not asked for');

    const ed = readFileSync(keys.get('client_ed25519'), 'utf8');
    const key_files = [
      {
        name: 'client_p256_sec1',
        description: "client_p256's key as a SEC 1 EC PRIVATE KEY section (openssl pkey -traditional).",
        derived_from: 'client_p256',
        expected: 'refused: an EC PRIVATE KEY section (#238 key loading step 3), exit 1, no connection',
        private_key: run(['pkey', '-in', keys.get('client_p256'), '-traditional']),
      },
      {
        name: 'client_rsa2048_pkcs1',
        description: "client_rsa2048's key as a PKCS#1 RSA PRIVATE KEY section (openssl pkey -traditional).",
        derived_from: 'client_rsa2048',
        expected: 'refused: an RSA PRIVATE KEY section (#238 key loading step 3), exit 1, no connection',
        private_key: run(['pkey', '-in', keys.get('client_rsa2048'), '-traditional']),
      },
      {
        name: 'client_ed25519_encrypted',
        description: "client_ed25519's key as a PKCS#8 ENCRYPTED PRIVATE KEY section (openssl pkcs8 -topk8 -v2 aes-256-cbc), encrypted with password; its salt and IV are random.",
        derived_from: 'client_ed25519',
        expected: 'refused: an ENCRYPTED PRIVATE KEY section (#238 key loading step 3), exit 1, no connection',
        private_key: run(['pkcs8', '-topk8', '-in', keys.get('client_ed25519'), '-v2', 'aes-256-cbc', '-passout', `pass:${PASSWORD}`]),
        password: PASSWORD,
      },
      {
        name: 'client_ed25519_two_sections',
        description: "client_ed25519's PRIVATE KEY section twice: either section alone is the good key, so only the section count refuses it.",
        derived_from: 'client_ed25519',
        expected: 'refused: a second PEM section (#238 key loading step 3), exit 1, no connection',
        private_key: ed + ed,
      },
      {
        name: 'client_ed25519_text_before',
        description: "client_ed25519's PRIVATE KEY section after one line of text.",
        derived_from: 'client_ed25519',
        expected: 'refused: text outside the section (#238 key loading step 3), exit 1, no connection',
        private_key: `skyoauth TEST-ONLY text before the section\n${ed}`,
      },
      {
        name: 'client_ed25519_text_after',
        description: "client_ed25519's PRIVATE KEY section before one line of text.",
        derived_from: 'client_ed25519',
        expected: 'refused: text outside the section (#238 key loading step 3), exit 1, no connection',
        private_key: `${ed}skyoauth TEST-ONLY text after the section\n`,
      },
    ];
    return {
      fixture_version: 1,
      kind: 'tls_test_certificates',
      description:
        'TEST-ONLY TLS certificates and private keys, committed on purpose (named by the *.test-key.json convention, conformance layout section 1.3). Never trust one of these CAs or use one of these keys anywhere but a test. Generated by the openssl command line tool through scripts/ci/gen-tls-fixtures.mjs, the ML-DSA entries (client_ca_mldsa65, client_mldsa44, client_mldsa65, client_mldsa87, client_ed25519_mldsa_ca, server_localhost_mldsa65) by the Python cryptography library (cryptography==50.0.1, generator-only) through scripts/ci/gen-tls-mldsa.py, since openssl 3.0 can neither make nor verify ML-DSA; no CA private key is kept. The committed file is authoritative: a re-run makes new keys and signatures with the same names, subjects, serials, windows and extensions, and scripts/ci/check-tls-fixtures.mjs checks those properties with openssl, the ML-DSA entries by their DER structure (their ML-DSA signatures and the match of an ML-DSA key to its certificate are verified at generation time only). Validity windows (D6 "Test certificates", #238 "Tests"): the CAs and every good leaf 2026-01-01T00:00:00Z to 2126-01-01T00:00:00Z, server_expired and client_expired 2026-01-01T00:00:00Z to 2026-02-01T00:00:00Z, server_not_yet_valid 2125-01-01T00:00:00Z to 2126-01-01T00:00:00Z; tests fix the time at clock through rustls time_provider. certificates[].verify is the result of openssl verify -attime clock against that CA for that purpose, through the intermediate certificate named by via (given as -untrusted) where a row names one; it is empty for the ML-DSA entries, which openssl 3.0 cannot verify. client_cross_ca and client_cross_ca_by_b are one cross-certified intermediate: the same subject and key, certified by cross_root_a and by cross_root_b. Readers: the D6 audit sink forwarder tests, the operator remote client (#238) tests and the admin listener (S7b) tests.',
      generator: 'scripts/ci/gen-tls-fixtures.mjs',
      openssl_version: version,
      clock: '2026-06-01T00:00:00Z',
      clock_unix: Date.parse('2026-06-01T00:00:00Z') / 1000,
      sentinel_san: SENTINEL_SAN,
      certificates,
      key_files,
    };
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

function main(argv) {
  let out = OUT;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--out' && i + 1 < argv.length) out = resolve(argv[++i]);
    else {
      console.error(`usage: gen-tls-fixtures.mjs [--out PATH] (unknown argument ${JSON.stringify(argv[i])})`);
      return 2;
    }
  }
  writeFileSync(out, `${JSON.stringify(generate(), null, 2)}\n`);
  console.log(`gen-tls-fixtures: wrote ${out}`);
  return 0;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exitCode = main(process.argv.slice(2));
