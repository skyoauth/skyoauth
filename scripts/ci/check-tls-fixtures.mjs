#!/usr/bin/env node
// Checks the committed TLS test fixtures against their documented
// properties (docs/testing/conformance-layout.md §1.3, "TLS test
// certificates").
//
//   node scripts/ci/check-tls-fixtures.mjs [--root DIR]
//
// The fixtures are one test-only key file,
// tests/conformance/fixtures/_tls/tls.test-key.json, written by
// scripts/ci/gen-tls-fixtures.mjs. The committed file is authoritative: the
// generator makes a fresh set (new keys and signatures) whenever it runs,
// so this check verifies properties, never bytes. It checks:
//   - files    the _tls directory holds exactly tls.test-key.json;
//   - shape    the envelope's members, and each entry's, are exactly the
//              documented ones (no extra, no missing), the description
//              says TEST-ONLY, the clock is 2026-06-01T00:00:00Z and
//              clock_unix the same instant in Unix seconds (1780272000);
//   - set      the certificate and key-file names are exactly the
//              documented set (EXPECTED_CERTIFICATES, EXPECTED_KEY_FILES),
//              in that order, and every documented property the envelope
//              states equals the documented value;
//   - openssl  each certificate, parsed by openssl: its subject, issuer,
//              serial, validity window (and its RFC 5280 time encoding:
//              UTCTime through 2049, GeneralizedTime from 2050), version 3,
//              critical basic constraints (CA:TRUE with the CA's documented
//              pathlen, 0 or 1, for a CA; CA:FALSE for a leaf), critical
//              key usage (certificate and CRL signing for a CA, digital
//              signature for a leaf), subjectAltName (absent where
//              documented absent), extended key usage and key algorithm
//              equal what the envelope states; `openssl verify -attime` at
//              the clock against each documented CA and purpose (through
//              the documented intermediate, given as -untrusted, where a
//              row names one in `via`) gives the documented result (ok,
//              expired, not_yet_valid, untrusted, unsuitable_purpose); a CA
//              certified by another verifies ok against its documented
//              issuer; each certificate is one CERTIFICATE section and each
//              leaf's private key one PKCS#8 PRIVATE KEY section, each
//              ending in a line feed, the key's public key matching, or for
//              the mismatched pair not matching, the certificate's;
//   - structural  the ML-DSA entries (`structural: true` in the documented
//              set, kept here only: every entry with an ML-DSA key, and
//              every entry an ML-DSA CA issues) are checked from their
//              certificate's DER with the minimal DER reader below instead
//              of openssl, which (3.0, here and in CI) can neither verify
//              ML-DSA signatures nor read ML-DSA keys; Node's crypto is not
//              used on ML-DSA either (CI's Node may differ from the one
//              that generated them). Exact values: version 3; serial;
//              subject and issuer, each one UTF8String CN, the issuer
//              equal to the documented issuer's subject (the issuer link
//              by name); the window and its RFC 5280 time encoding; the
//              signature algorithm OID, equal in the TBS and outside it and
//              with no parameters, is the issuer's key algorithm's
//              (ML-DSA-44 2.16.840.1.101.3.4.3.17, -65 .18, -87 .19,
//              ecdsa-with-SHA256 1.2.840.10045.4.3.2 for server_ca and
//              client_ca); the SubjectPublicKeyInfo OID is the entry's key
//              algorithm's (ML-DSA as above, Ed25519 1.3.101.112), with no
//              parameters and the key length of that algorithm; an ML-DSA
//              signature has that algorithm's length, and an ECDSA one
//              (an openssl-made P-256 CA's) is verified with node:crypto
//              against that CA's certificate; the extensions are exactly
//              those the generator writes, in its order: basic constraints
//              (critical, CA:TRUE with the pathlen or CA:FALSE), key usage
//              (critical), extended key usage and subjectAltName as
//              documented (absent where documented absent), subject key
//              identifier (the SHA-1 of the public key) and authority key
//              identifier (the issuer certificate's subject key
//              identifier, read from its DER: the issuer link by key). A
//              leaf's private key is one PKCS#8 PRIVATE KEY section of
//              version 0 with the entry's key algorithm OID and no
//              attributes, an ML-DSA key in its 32-byte seed form; an
//              Ed25519 key's public key (openssl) equals the
//              certificate's. An ML-DSA key cannot be matched to its
//              certificate without ML-DSA, so that match, and every
//              ML-DSA signature, is verified at generation time only
//              (scripts/ci/gen-tls-mldsa.py); their verify rows are empty;
//   - cross    the two certificates of the cross-certified intermediate
//              (CROSS_PAIRS) have the same subject and public key and
//              another issuer and serial, as openssl reads them;
//   - keys     each hand-made key file has the documented PEM labels, the
//              documented text outside its sections (none between them),
//              LF line ends, and holds the private key of the entry it is
//              derived from. The encrypted one must really be encrypted:
//              its DER is PBES2 with PBKDF2 and aes-256-cbc (openssl
//              asn1parse), it decrypts with its documented password (at
//              least 8 characters) and not with a wrong or empty one
//              (openssl 3.0 reads a plain PKCS#8 key under an ENCRYPTED
//              PRIVATE KEY label with any password, so decrypting alone
//              proves nothing).
// The documented set itself is checked first (checkDocumentedSet): every
// name it refers to, as an issuer, a verify row's CA or via, or a cross
// pair, is an entry of the right kind, and `structural` is set exactly on
// the ML-DSA entries, which have no verify rows.
// Errors exit 1, one per line. Usage errors and a missing openssl exit 2.
// Needs Node (>=20) and the openssl command line tool (OpenSSL 3), no
// network, no dependencies.

import { spawnSync } from 'node:child_process';
import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const TLS_DIR = 'tests/conformance/fixtures/_tls';
export const TLS_FILE = 'tls.test-key.json';
export const CLOCK = '2026-06-01T00:00:00Z';
// CLOCK in Unix seconds, for readers that build a time provider from an
// integer: Date.parse(CLOCK) / 1000.
export const CLOCK_UNIX = 1780272000;
export const SENTINEL_SAN = 'redaction-sentinel-5f0c2e9a.skyoauth.invalid';

const GOOD = ['2026-01-01T00:00:00Z', '2126-01-01T00:00:00Z'];
const EXPIRED = ['2026-01-01T00:00:00Z', '2026-02-01T00:00:00Z'];
const NOT_YET_VALID = ['2125-01-01T00:00:00Z', '2126-01-01T00:00:00Z'];
const LOCALHOST = ['DNS:localhost', 'IP:127.0.0.1', 'IP:::1'];

// A CA: self-signed, P-256 and pathlen:0 unless `fields` says otherwise.
// `pathlen` is documented here only (the envelope does not state it);
// openssl must read it from the certificate's basic constraints.
const ca = (name, cn, serial, fields = {}) => ({
  name,
  role: 'ca',
  issuer: name,
  subject: `CN=${cn}`,
  key_algorithm: 'P-256',
  serial,
  window: GOOD,
  is_ca: true,
  pathlen: 0,
  san: null,
  eku: null,
  verify: [{ ca: fields.issuer ?? name, purpose: 'any', result: 'ok' }],
  key_matches_certificate: null,
  ...fields,
});
const server = (name, fields) => ({
  name,
  role: 'server',
  issuer: 'server_ca',
  key_algorithm: 'P-256',
  window: GOOD,
  is_ca: false,
  san: LOCALHOST,
  eku: ['serverAuth'],
  key_matches_certificate: true,
  ...fields,
});
const client = (name, fields) => ({
  name,
  role: 'client',
  issuer: 'client_ca',
  window: GOOD,
  is_ca: false,
  san: null,
  eku: ['clientAuth'],
  key_matches_certificate: true,
  verify: [
    { ca: 'client_ca', purpose: 'sslclient', result: 'ok' },
    { ca: 'server_ca', purpose: 'sslclient', result: 'untrusted' },
    { ca: 'client_ca', purpose: 'sslserver', result: 'unsuitable_purpose' },
  ],
  ...fields,
});
const serverOk = [{ ca: 'server_ca', purpose: 'sslserver', result: 'ok' }];
// A client leaf under a CA other than client_ca: verifies under that CA
// only.
const underOnly = (anchor) => [
  { ca: anchor, purpose: 'sslclient', result: 'ok' },
  { ca: 'client_ca', purpose: 'sslclient', result: 'untrusted' },
];
// An ML-DSA entry (an ML-DSA key, or an ML-DSA CA's signature): openssl
// 3.0 cannot verify it, so it has no verify rows and the structural check
// replaces the openssl one.
const structural = { verify: [], structural: true };

// The documented set, in envelope order. Every property here is checked
// twice: the envelope must state it, and openssl must read it from the
// certificate. A verify row is { ca, via?, purpose, result }: `via` names
// the intermediate CA entry given to openssl verify as -untrusted (the
// path from the leaf to the root `ca` goes through it).
export const EXPECTED_CERTIFICATES = [
  ca('server_ca', 'skyoauth TEST-ONLY server CA', '1001'),
  ca('client_ca', 'skyoauth TEST-ONLY client CA', '1002'),
  ca('unrelated_ca', 'skyoauth TEST-ONLY unrelated CA', '1003'),
  ca('client_ca_2', 'skyoauth TEST-ONLY client CA 2', '1004'),
  ca('client_ca_rsa', 'skyoauth TEST-ONLY client CA RSA', '1005', { key_algorithm: 'RSA-2048' }),
  ca('client_ca_p384', 'skyoauth TEST-ONLY client CA P-384', '1006', { key_algorithm: 'P-384' }),
  ca('cross_root_a', 'skyoauth TEST-ONLY cross root A', '1007', { pathlen: 1 }),
  ca('cross_root_b', 'skyoauth TEST-ONLY cross root B', '1008', { pathlen: 1 }),
  ca('client_cross_ca', 'skyoauth TEST-ONLY client cross CA', '1009', {
    issuer: 'cross_root_a',
    verify: [
      { ca: 'cross_root_a', purpose: 'any', result: 'ok' },
      { ca: 'cross_root_b', purpose: 'any', result: 'untrusted' },
    ],
  }),
  ca('client_cross_ca_by_b', 'skyoauth TEST-ONLY client cross CA', '1010', {
    issuer: 'cross_root_b',
    verify: [
      { ca: 'cross_root_b', purpose: 'any', result: 'ok' },
      { ca: 'cross_root_a', purpose: 'any', result: 'untrusted' },
    ],
  }),
  ca('client_ca_mldsa65', 'skyoauth TEST-ONLY client CA ML-DSA-65', '1011', { key_algorithm: 'ML-DSA-65', ...structural }),
  server('server_localhost', {
    subject: 'CN=skyoauth TEST-ONLY server localhost',
    serial: '2001',
    verify: [
      ...serverOk,
      { ca: 'unrelated_ca', purpose: 'sslserver', result: 'untrusted' },
      { ca: 'server_ca', purpose: 'sslclient', result: 'unsuitable_purpose' },
    ],
  }),
  server('server_localhost_ed25519', { subject: 'CN=skyoauth TEST-ONLY server localhost Ed25519', key_algorithm: 'Ed25519', serial: '2002', verify: serverOk }),
  server('server_sentinel', { subject: `CN=${SENTINEL_SAN}`, serial: '2003', san: [`DNS:${SENTINEL_SAN}`], verify: serverOk }),
  server('server_wrong_name', { subject: 'CN=wrong-name.skyoauth.invalid', serial: '2004', san: ['DNS:wrong-name.skyoauth.invalid'], verify: serverOk }),
  server('server_unrelated_ca', {
    subject: 'CN=skyoauth TEST-ONLY server localhost (unrelated CA)',
    issuer: 'unrelated_ca',
    serial: '2005',
    verify: [
      { ca: 'server_ca', purpose: 'sslserver', result: 'untrusted' },
      { ca: 'unrelated_ca', purpose: 'sslserver', result: 'ok' },
    ],
  }),
  server('server_cn_only', { subject: 'CN=localhost', serial: '2006', san: null, verify: serverOk }),
  server('server_expired', { subject: 'CN=skyoauth TEST-ONLY server localhost (expired)', serial: '2007', window: EXPIRED, verify: [{ ca: 'server_ca', purpose: 'sslserver', result: 'expired' }] }),
  server('server_not_yet_valid', {
    subject: 'CN=skyoauth TEST-ONLY server localhost (not yet valid)',
    serial: '2008',
    window: NOT_YET_VALID,
    verify: [{ ca: 'server_ca', purpose: 'sslserver', result: 'not_yet_valid' }],
  }),
  server('server_localhost_p521', { subject: 'CN=skyoauth TEST-ONLY server localhost P-521', key_algorithm: 'P-521', serial: '2009', verify: serverOk }),
  client('client_ed25519', { subject: 'CN=skyoauth TEST-ONLY operator client Ed25519', key_algorithm: 'Ed25519', serial: '3001' }),
  client('client_p256', { subject: 'CN=skyoauth TEST-ONLY operator client P-256', key_algorithm: 'P-256', serial: '3002' }),
  client('client_p384', { subject: 'CN=skyoauth TEST-ONLY operator client P-384', key_algorithm: 'P-384', serial: '3003' }),
  client('client_rsa2048', { subject: 'CN=skyoauth TEST-ONLY operator client RSA', key_algorithm: 'RSA-2048', serial: '3004' }),
  client('client_p521', { subject: 'CN=skyoauth TEST-ONLY operator client P-521', key_algorithm: 'P-521', serial: '3005' }),
  client('client_ed25519_mismatched_key', {
    subject: 'CN=skyoauth TEST-ONLY operator client Ed25519',
    key_algorithm: 'Ed25519',
    serial: '3001',
    key_matches_certificate: false,
  }),
  client('client_expired', {
    subject: 'CN=skyoauth TEST-ONLY operator client Ed25519 (expired)',
    key_algorithm: 'Ed25519',
    serial: '3006',
    window: EXPIRED,
    verify: [{ ca: 'client_ca', purpose: 'sslclient', result: 'expired' }],
  }),
  client('client_unrelated_ca', { subject: 'CN=skyoauth TEST-ONLY operator client Ed25519 (unrelated CA)', issuer: 'unrelated_ca', key_algorithm: 'Ed25519', serial: '3007', verify: underOnly('unrelated_ca') }),
  client('client_ca2_ed25519', { subject: 'CN=skyoauth TEST-ONLY operator client Ed25519 (client CA 2)', issuer: 'client_ca_2', key_algorithm: 'Ed25519', serial: '3008', verify: underOnly('client_ca_2') }),
  client('client_rsa_ca_ed25519', { subject: 'CN=skyoauth TEST-ONLY operator client Ed25519 (RSA CA)', issuer: 'client_ca_rsa', key_algorithm: 'Ed25519', serial: '3009', verify: underOnly('client_ca_rsa') }),
  client('client_rsa_ca_p256', { subject: 'CN=skyoauth TEST-ONLY operator client P-256 (RSA CA)', issuer: 'client_ca_rsa', key_algorithm: 'P-256', serial: '3010', verify: underOnly('client_ca_rsa') }),
  client('client_p384_ca_ed25519', { subject: 'CN=skyoauth TEST-ONLY operator client Ed25519 (P-384 CA)', issuer: 'client_ca_p384', key_algorithm: 'Ed25519', serial: '3011', verify: underOnly('client_ca_p384') }),
  client('client_p384_ca_p256', { subject: 'CN=skyoauth TEST-ONLY operator client P-256 (P-384 CA)', issuer: 'client_ca_p384', key_algorithm: 'P-256', serial: '3012', verify: underOnly('client_ca_p384') }),
  client('client_cross_leaf', {
    subject: 'CN=skyoauth TEST-ONLY operator client Ed25519 (cross-certified)',
    issuer: 'client_cross_ca',
    key_algorithm: 'Ed25519',
    serial: '3013',
    verify: [
      { ca: 'cross_root_a', via: 'client_cross_ca', purpose: 'sslclient', result: 'ok' },
      { ca: 'cross_root_b', via: 'client_cross_ca_by_b', purpose: 'sslclient', result: 'ok' },
      { ca: 'cross_root_a', purpose: 'sslclient', result: 'untrusted' },
      { ca: 'client_ca', purpose: 'sslclient', result: 'untrusted' },
    ],
  }),
  client('client_rsa8192', { subject: 'CN=skyoauth TEST-ONLY operator client RSA 8192', key_algorithm: 'RSA-8192', serial: '3014' }),
  server('server_localhost_rsa8192', { subject: 'CN=skyoauth TEST-ONLY server localhost RSA 8192', key_algorithm: 'RSA-8192', serial: '2010', verify: serverOk }),
  client('client_mldsa44', { subject: 'CN=skyoauth TEST-ONLY operator client ML-DSA-44', key_algorithm: 'ML-DSA-44', serial: '3015', ...structural }),
  client('client_mldsa65', { subject: 'CN=skyoauth TEST-ONLY operator client ML-DSA-65', key_algorithm: 'ML-DSA-65', serial: '3016', ...structural }),
  client('client_mldsa87', { subject: 'CN=skyoauth TEST-ONLY operator client ML-DSA-87', key_algorithm: 'ML-DSA-87', serial: '3017', ...structural }),
  client('client_ed25519_mldsa_ca', { subject: 'CN=skyoauth TEST-ONLY operator client Ed25519 (ML-DSA-65 CA)', issuer: 'client_ca_mldsa65', key_algorithm: 'Ed25519', serial: '3018', ...structural }),
  server('server_localhost_mldsa65', { subject: 'CN=skyoauth TEST-ONLY server localhost ML-DSA-65', key_algorithm: 'ML-DSA-65', serial: '2011', ...structural }),
];

// The cross-certified intermediate: two CA entries with the same subject
// and the same public key, but another issuer and another serial, so a
// leaf it issues verifies under either issuer.
export const CROSS_PAIRS = [['client_cross_ca', 'client_cross_ca_by_b']];

// Hand-made key files (#238, "Client credential and key loading" step 3
// and "Tests", key loading). `labels` are the PEM section labels in file
// order; `before`/`after` whether text stands outside the sections.
export const EXPECTED_KEY_FILES = [
  { name: 'client_p256_sec1', derived_from: 'client_p256', labels: ['EC PRIVATE KEY'], before: false, after: false, password: false },
  { name: 'client_rsa2048_pkcs1', derived_from: 'client_rsa2048', labels: ['RSA PRIVATE KEY'], before: false, after: false, password: false },
  { name: 'client_ed25519_encrypted', derived_from: 'client_ed25519', labels: ['ENCRYPTED PRIVATE KEY'], before: false, after: false, password: true },
  { name: 'client_ed25519_two_sections', derived_from: 'client_ed25519', labels: ['PRIVATE KEY', 'PRIVATE KEY'], before: false, after: false, password: false },
  { name: 'client_ed25519_text_before', derived_from: 'client_ed25519', labels: ['PRIVATE KEY'], before: true, after: false, password: false },
  { name: 'client_ed25519_text_after', derived_from: 'client_ed25519', labels: ['PRIVATE KEY'], before: false, after: true, password: false },
];

const TOP_KEYS = ['fixture_version', 'kind', 'description', 'generator', 'openssl_version', 'clock', 'clock_unix', 'sentinel_san', 'certificates', 'key_files'];
const CA_KEYS = ['name', 'role', 'description', 'issuer', 'subject', 'key_algorithm', 'serial', 'not_before', 'not_after', 'is_ca', 'san', 'eku', 'verify', 'certificate'];
const LEAF_KEYS = [...CA_KEYS, 'private_key', 'key_matches_certificate'];
const KEY_FILE_KEYS = ['name', 'description', 'derived_from', 'expected', 'private_key'];
const VERIFY_ROW_KEYS = ['ca', 'via', 'purpose', 'result'];
const VERIFY_CODES = new Map([
  [9, 'not_yet_valid'],
  [10, 'expired'],
  [20, 'untrusted'],
  [26, 'unsuitable_purpose'],
]);
const EKU_NAMES = new Map([
  ['TLS Web Server Authentication', 'serverAuth'],
  ['TLS Web Client Authentication', 'clientAuth'],
]);

// The structural check's exact values. KEY_OIDS: the SubjectPublicKeyInfo
// (and PKCS#8) algorithm of a structural entry's key; SIGNATURE_OIDS: the
// signature algorithm an issuer's key makes (an ECDSA P-256 CA signs with
// SHA-256, the generator's default_md). ML-DSA: FIPS 204, RFC 9881.
export const KEY_OIDS = {
  'ML-DSA-44': '2.16.840.1.101.3.4.3.17',
  'ML-DSA-65': '2.16.840.1.101.3.4.3.18',
  'ML-DSA-87': '2.16.840.1.101.3.4.3.19',
  Ed25519: '1.3.101.112',
};
export const SIGNATURE_OIDS = {
  'P-256': '1.2.840.10045.4.3.2',
  'ML-DSA-44': KEY_OIDS['ML-DSA-44'],
  'ML-DSA-65': KEY_OIDS['ML-DSA-65'],
  'ML-DSA-87': KEY_OIDS['ML-DSA-87'],
};
const PUBLIC_KEY_BYTES = { 'ML-DSA-44': 1312, 'ML-DSA-65': 1952, 'ML-DSA-87': 2592, Ed25519: 32 };
const SIGNATURE_BYTES = { 'ML-DSA-44': 2420, 'ML-DSA-65': 3309, 'ML-DSA-87': 4627 };
const OID_NAMES = new Map([...Object.entries(KEY_OIDS).map(([k, v]) => [v, k]), ['1.2.840.10045.4.3.2', 'ecdsa-with-SHA256'], ['1.2.840.10045.2.1', 'id-ecPublicKey'], ['1.2.840.113549.1.1.1', 'rsaEncryption'], ['1.2.840.113549.1.1.11', 'sha256WithRSAEncryption']]);
const oidLabel = (oid) => (OID_NAMES.has(oid) ? `${OID_NAMES.get(oid)} (${oid})` : oid);
const EXT = { bc: '2.5.29.19', ku: '2.5.29.15', eku: '2.5.29.37', san: '2.5.29.17', ski: '2.5.29.14', aki: '2.5.29.35' };
const EXT_NAMES = new Map([
  [EXT.bc, 'basicConstraints'],
  [EXT.ku, 'keyUsage'],
  [EXT.eku, 'extendedKeyUsage'],
  [EXT.san, 'subjectAltName'],
  [EXT.ski, 'subjectKeyIdentifier'],
  [EXT.aki, 'authorityKeyIdentifier'],
]);
const EKU_OIDS = new Map([
  ['1.3.6.1.5.5.7.3.1', 'serverAuth'],
  ['1.3.6.1.5.5.7.3.2', 'clientAuth'],
]);
const isMldsa = (alg) => typeof alg === 'string' && alg.startsWith('ML-DSA');

// ---------------------------------------------------------------------------
// openssl

export function opensslVersion() {
  const r = spawnSync('openssl', ['version'], { encoding: 'utf8' });
  if (r.error || r.status !== 0) return null;
  return r.stdout.trim();
}

function openssl(args, input) {
  const r = spawnSync('openssl', args, { input, encoding: 'utf8' });
  if (r.error) throw r.error;
  return { status: r.status, out: r.stdout, err: r.stderr };
}

const epoch = (iso) => String(Math.floor(Date.parse(iso) / 1000));

// "2026-01-01 00:00:00Z" (openssl -dateopt iso_8601) -> "2026-01-01T00:00:00Z"
const isoOf = (s) => s.trim().replace(' ', 'T');

// "DNS:a, IP Address:0:0:0:0:0:0:0:1" -> ["DNS:a", "IP:::1"]
function sansOf(text) {
  return text
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => (s.startsWith('IP Address:') ? `IP:${canonicalIp(s.slice('IP Address:'.length))}` : s));
}

// IPv4 as is; IPv6 in RFC 5952 form (the longest run of two or more zero
// groups as ::, lowercase, no leading zeros).
export function canonicalIp(ip) {
  if (!ip.includes(':')) return ip;
  let groups;
  if (ip.includes('::')) {
    const [a, b] = ip.split('::');
    const left = a ? a.split(':') : [];
    const right = b ? b.split(':') : [];
    groups = [...left, ...Array(8 - left.length - right.length).fill('0'), ...right];
  } else groups = ip.split(':');
  groups = groups.map((g) => parseInt(g, 16).toString(16));
  let best = [-1, 0];
  for (let i = 0; i < 8; ) {
    if (groups[i] !== '0') {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && groups[j] === '0') j++;
    if (j - i > best[1] && j - i >= 2) best = [i, j - i];
    i = j;
  }
  if (best[0] < 0) return groups.join(':');
  return `${groups.slice(0, best[0]).join(':')}::${groups.slice(best[0] + best[1]).join(':')}`;
}

const canonicalSan = (s) => (s.startsWith('IP:') ? `IP:${canonicalIp(s.slice(3))}` : s);

// The extension blocks of `openssl x509 -noout -ext ...`: name -> value text.
function extensionsOf(text) {
  const exts = new Map();
  let current = null;
  for (const line of text.split('\n')) {
    if (/^\S/.test(line)) {
      current = line.replace(/:\s*(critical)?\s*$/, '').trim();
      exts.set(current, { critical: /critical\s*$/.test(line), value: '' });
    } else if (current && line.trim()) exts.get(current).value += (exts.get(current).value ? '\n' : '') + line.trim();
  }
  return exts;
}

function keyAlgorithmOf(text) {
  const alg = /Public Key Algorithm: (\S+)/.exec(text)?.[1];
  if (alg === 'ED25519') return 'Ed25519';
  if (alg === 'id-ecPublicKey') {
    const curve = /NIST CURVE: (P-\d+)/.exec(text)?.[1];
    return curve ?? 'EC (unknown curve)';
  }
  if (alg === 'rsaEncryption') return `RSA-${/Public-Key: \((\d+) bit\)/.exec(text)?.[1]}`;
  return alg ?? 'unknown';
}

// The PEM sections of a text: [{ label, pem, start, end }].
export function pemSections(text) {
  const out = [];
  const re = /-----BEGIN ([A-Z0-9 ]+)-----\n[\s\S]*?-----END \1-----\n?/g;
  for (let m; (m = re.exec(text)); ) out.push({ label: m[1], pem: m[0], start: m.index, end: m.index + m[0].length });
  return out;
}

// ---------------------------------------------------------------------------
// A minimal DER reader (definite lengths, single-byte tags), for the
// structural check: no dependency and no crypto library reads the ML-DSA
// certificates.

// The TLV at `off`: { tag, off, start, end, body, der }; throws on a
// truncated or non-minimal encoding.
export function derRead(buf, off = 0, limit = buf.length) {
  if (off + 2 > limit) throw new Error(`truncated at byte ${off}`);
  const tag = buf[off];
  if ((tag & 0x1f) === 0x1f) throw new Error(`a multi-byte tag at byte ${off}`);
  let len = buf[off + 1];
  let start = off + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4 || start + n > limit) throw new Error(`a bad length at byte ${off}`);
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[start + i];
    if (buf[start] === 0 || len < 0x80) throw new Error(`a non-minimal length at byte ${off}`);
    start += n;
  }
  if (start + len > limit) throw new Error(`truncated at byte ${off}`);
  return { tag, off, start, end: start + len, body: buf.subarray(start, start + len), der: buf.subarray(off, start + len) };
}

// The TLVs that fill `node`'s contents exactly.
export function derChildren(buf, node) {
  const out = [];
  for (let off = node.start; off < node.end; ) {
    const child = derRead(buf, off, node.end);
    out.push(child);
    off = child.end;
  }
  return out;
}

function derExpect(node, tag, what) {
  if (!node || node.tag !== tag) throw new Error(`${what}: tag 0x${tag.toString(16).padStart(2, '0')} wanted, found ${node ? `0x${node.tag.toString(16).padStart(2, '0')}` : 'nothing'}`);
  return node;
}

export function oidOf(node) {
  derExpect(node, 0x06, 'an OBJECT IDENTIFIER');
  const b = node.body;
  if (!b.length) throw new Error('an empty OBJECT IDENTIFIER');
  const arcs = [];
  let v = 0n;
  for (let i = 0; i < b.length; i++) {
    v = (v << 7n) | BigInt(b[i] & 0x7f);
    if (!(b[i] & 0x80)) {
      arcs.push(v);
      v = 0n;
    } else if (i === b.length - 1) throw new Error('a truncated OBJECT IDENTIFIER');
  }
  const first = arcs[0] < 80n ? arcs[0] / 40n : 2n;
  return [first, arcs[0] - first * 40n, ...arcs.slice(1)].join('.');
}

// An AlgorithmIdentifier: { oid, params (the DER of the parameters, or
// null when absent), der }.
function algorithmOf(buf, node, what) {
  const kids = derChildren(buf, derExpect(node, 0x30, what));
  if (kids.length < 1 || kids.length > 2) throw new Error(`${what}: not an AlgorithmIdentifier`);
  return { oid: oidOf(kids[0]), params: kids[1] ? kids[1].der : null, der: node.der };
}

// A Name as RFC 2253 text of its attributes (CN=..., others by OID), and
// whether every value is a UTF8String.
function nameOf(buf, node) {
  const parts = [];
  let utf8 = true;
  for (const rdn of derChildren(buf, derExpect(node, 0x30, 'a Name'))) {
    for (const ava of derChildren(buf, derExpect(rdn, 0x31, 'a RelativeDistinguishedName'))) {
      const [type, value] = derChildren(buf, derExpect(ava, 0x30, 'an AttributeTypeAndValue'));
      const oid = oidOf(type);
      if (value.tag !== 0x0c) utf8 = false;
      parts.push(`${oid === '2.5.4.3' ? 'CN' : oid}=${value.body.toString('utf8')}`);
    }
  }
  return { text: parts.reverse().join(','), utf8 };
}

// A Time: { encoding: 'UTCTIME' | 'GENERALIZEDTIME', iso }.
function timeOf(node) {
  const text = node.body.toString('latin1');
  let m;
  if (node.tag === 0x17 && (m = /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(text))) return { encoding: 'UTCTIME', iso: `${Number(m[1]) < 50 ? '20' : '19'}${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z` };
  if (node.tag === 0x18 && (m = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(text))) return { encoding: 'GENERALIZEDTIME', iso: `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z` };
  throw new Error(`not a UTCTime or GeneralizedTime of RFC 5280's form: ${JSON.stringify(text)}`);
}

// A BIT STRING with no unused bits: its bytes.
function bitsOf(node, what) {
  derExpect(node, 0x03, what);
  if (node.body[0] !== 0) throw new Error(`${what}: ${node.body[0]} unused bits`);
  return node.body.subarray(1);
}

// The DER of a PEM text's first section.
export function derOfPem(pem) {
  return Buffer.from(pem.replace(/-----(BEGIN|END) [A-Z0-9 ]+-----/g, '').replace(/\s/g, ''), 'base64');
}

// An X.509 certificate's DER, read structurally (RFC 5280 4.1). Throws on
// anything that is not a certificate's shape.
export function parseCertificate(der) {
  const top = derExpect(derRead(der, 0), 0x30, 'Certificate');
  if (top.end !== der.length) throw new Error(`${der.length - top.end} bytes after the certificate`);
  const outer = derChildren(der, top);
  if (outer.length !== 3) throw new Error('a Certificate is tbsCertificate, signatureAlgorithm, signatureValue');
  const [tbsNode, sigAlgNode, sigNode] = outer;
  const tbs = derChildren(der, derExpect(tbsNode, 0x30, 'tbsCertificate'));
  let i = 0;
  let version = 1;
  if (tbs[i]?.tag === 0xa0) {
    const [v] = derChildren(der, tbs[i++]);
    derExpect(v, 0x02, 'version');
    version = Number(v.body.readUIntBE(0, v.body.length)) + 1;
  }
  const serialNode = derExpect(tbs[i++], 0x02, 'serialNumber');
  if (serialNode.body[0] & 0x80) throw new Error('a negative serial');
  const serial = serialNode.body.toString('hex').replace(/^0+(?=.)/, '').toUpperCase();
  const tbsSignature = algorithmOf(der, tbs[i++], 'signature');
  const issuer = nameOf(der, tbs[i++]);
  const [nb, na, ...moreTimes] = derChildren(der, derExpect(tbs[i++], 0x30, 'validity'));
  if (!na || moreTimes.length) throw new Error('validity is notBefore and notAfter');
  const subject = nameOf(der, tbs[i++]);
  const spkiNode = derExpect(tbs[i++], 0x30, 'subjectPublicKeyInfo');
  const [spkiAlg, spkiKey, ...spkiMore] = derChildren(der, spkiNode);
  if (spkiMore.length) throw new Error('subjectPublicKeyInfo is algorithm and subjectPublicKey');
  const extensions = [];
  let extensionsNode = null;
  for (; i < tbs.length; i++) {
    if (tbs[i].tag === 0xa3 && !extensionsNode) extensionsNode = tbs[i];
    else throw new Error(`an unexpected field (tag 0x${tbs[i].tag.toString(16)}) in tbsCertificate`);
  }
  if (extensionsNode) {
    const [list, ...rest] = derChildren(der, extensionsNode);
    if (rest.length) throw new Error('extensions hold one SEQUENCE');
    for (const ext of derChildren(der, derExpect(list, 0x30, 'extensions'))) {
      const kids = derChildren(der, derExpect(ext, 0x30, 'an Extension'));
      const oid = oidOf(kids[0]);
      let critical = false;
      let k = 1;
      if (kids[k]?.tag === 0x01) {
        if (kids[k].body.length !== 1 || kids[k].body[0] !== 0xff) throw new Error(`extension ${oid}: critical must be absent or TRUE (0xff) in DER`);
        critical = true;
        k++;
      }
      const value = derExpect(kids[k], 0x04, `extension ${oid} extnValue`);
      if (kids.length !== k + 1) throw new Error(`extension ${oid}: extra fields`);
      extensions.push({ oid, critical, value: value.body });
    }
  }
  return {
    version,
    serial,
    tbsSignature,
    issuer,
    notBefore: timeOf(nb),
    notAfter: timeOf(na),
    subject,
    spki: { algorithm: algorithmOf(der, spkiAlg, 'subjectPublicKeyInfo algorithm'), publicKey: bitsOf(spkiKey, 'subjectPublicKey'), der: spkiNode.der },
    extensions,
    tbsDer: tbsNode.der,
    signatureAlgorithm: algorithmOf(der, sigAlgNode, 'signatureAlgorithm'),
    signature: bitsOf(sigNode, 'signatureValue'),
  };
}

// A PKCS#8 PrivateKeyInfo's DER (RFC 5208, version 0, no attributes):
// { algorithm, privateKey (the OCTET STRING's contents) }.
export function parsePrivateKeyInfo(der) {
  const top = derExpect(derRead(der, 0), 0x30, 'PrivateKeyInfo');
  if (top.end !== der.length) throw new Error(`${der.length - top.end} bytes after the key`);
  const kids = derChildren(der, top);
  if (kids.length !== 3) throw new Error('a PrivateKeyInfo of version 0 is version, privateKeyAlgorithm, privateKey (no attributes, no public key)');
  const v = derExpect(kids[0], 0x02, 'version');
  if (v.body.length !== 1 || v.body[0] !== 0) throw new Error('version must be 0');
  return { algorithm: algorithmOf(der, kids[1], 'privateKeyAlgorithm'), privateKey: derExpect(kids[2], 0x04, 'privateKey').body };
}

// SubjectAltName GeneralNames as DNS:/IP: strings.
function sansOfDer(value) {
  const buf = Buffer.from(value);
  const out = [];
  for (const g of derChildren(buf, derExpect(derRead(buf, 0), 0x30, 'GeneralNames'))) {
    if (g.tag === 0x82) out.push(`DNS:${g.body.toString('latin1')}`);
    else if (g.tag === 0x87 && g.body.length === 4) out.push(`IP:${[...g.body].join('.')}`);
    else if (g.tag === 0x87 && g.body.length === 16) out.push(`IP:${canonicalIp(g.body.toString('hex').match(/.{4}/g).join(':'))}`);
    else out.push(`(GeneralName tag 0x${g.tag.toString(16)})`);
  }
  return out;
}

// ---------------------------------------------------------------------------
// The documented set's own consistency

// Checks that a documented set (EXPECTED_CERTIFICATES, or a test's copy)
// refers only to entries it holds: every issuer is a CA entry, a CA's
// pathlen is 0 or 1 (a leaf has none), a CA certified by another verifies
// against its issuer, every verify row names a CA entry as `ca` and, as
// `via`, a CA entry that the row's `ca` issued, and each cross pair is two
// CA entries with the same subject and key algorithm but another issuer
// and serial. Returns the list of error messages.
export function checkDocumentedSet(expected = EXPECTED_CERTIFICATES, pairs = CROSS_PAIRS) {
  const errors = [];
  const err = (m) => errors.push(`documented set: ${m}`);
  const byName = new Map(expected.map((e) => [e.name, e]));
  const isCa = (n) => byName.get(n)?.role === 'ca';
  for (const e of expected) {
    if (!isCa(e.issuer)) err(`${e.name}: issuer ${e.issuer} is not a CA entry`);
    if (e.role === 'ca' && e.pathlen !== 0 && e.pathlen !== 1) err(`${e.name}: pathlen must be 0 or 1, is ${JSON.stringify(e.pathlen)}`);
    if (e.role !== 'ca' && 'pathlen' in e) err(`${e.name}: a leaf has no pathlen`);
    if (e.role === 'ca' && e.issuer !== e.name && !e.structural && !e.verify.some((v) => v.ca === e.issuer && !v.via && v.result === 'ok')) err(`${e.name}: a CA certified by ${e.issuer} must verify ok against it`);
    // The structural entries: exactly those with an ML-DSA key or an
    // ML-DSA issuer, with no verify rows, a key and issuer the structural
    // check knows, and (an ML-DSA leaf) a matching key.
    const issuerAlg = byName.get(e.issuer)?.key_algorithm;
    const wantStructural = isMldsa(e.key_algorithm) || isMldsa(issuerAlg);
    if ('structural' in e && e.structural !== true) err(`${e.name}: structural is true or absent`);
    if (Boolean(e.structural) !== wantStructural) err(`${e.name}: ${wantStructural ? 'an ML-DSA key or issuer needs structural: true' : 'structural is only for an ML-DSA key or issuer'}`);
    if (e.structural) {
      if (e.verify.length) err(`${e.name}: a structural entry has no verify rows (openssl 3.0 cannot verify ML-DSA)`);
      if (!(e.key_algorithm in KEY_OIDS)) err(`${e.name}: the structural check knows no key algorithm ${e.key_algorithm}`);
      if (!(issuerAlg in SIGNATURE_OIDS)) err(`${e.name}: the structural check knows no signature of a ${issuerAlg} issuer`);
      if (e.role !== 'ca' && e.key_matches_certificate !== true) err(`${e.name}: a structural leaf's key matches its certificate (checked at generation time)`);
    } else if (!e.verify.length) err(`${e.name}: needs at least one verify row`);
    for (const v of e.verify) {
      const row = JSON.stringify(v);
      if (!same(Object.keys(v), VERIFY_ROW_KEYS.filter((k) => k !== 'via' || 'via' in v))) err(`${e.name}: verify row ${row} must have the members ${VERIFY_ROW_KEYS.join(', ')} (via optional), in that order`);
      if (!isCa(v.ca)) err(`${e.name}: verify row ${row} names ${v.ca}, which is not a CA entry`);
      else if (byName.get(v.ca).structural || byName.get(v.via)?.structural) err(`${e.name}: verify row ${row} names a structural (ML-DSA) CA, which openssl 3.0 cannot verify with`);
      if ('via' in v) {
        const via = byName.get(v.via);
        if (!via) err(`${e.name}: verify row ${row} names via ${v.via}, which is no certificate entry`);
        else if (via.role !== 'ca' || via.issuer === via.name) err(`${e.name}: verify row ${row} names via ${v.via}, which is not an intermediate (a CA certified by another)`);
        else if (via.issuer !== v.ca) err(`${e.name}: verify row ${row} names via ${v.via}, which ${v.ca} did not issue (its issuer is ${via.issuer})`);
      }
    }
  }
  for (const [a, b] of pairs) {
    const x = byName.get(a);
    const y = byName.get(b);
    if (!x || !y || x.role !== 'ca' || y.role !== 'ca') {
      err(`cross pair ${a}, ${b}: both must be CA entries`);
      continue;
    }
    if (x.subject !== y.subject) err(`cross pair ${a}, ${b}: the subjects must be equal`);
    if (x.key_algorithm !== y.key_algorithm) err(`cross pair ${a}, ${b}: the key algorithms must be equal`);
    if (x.issuer === y.issuer) err(`cross pair ${a}, ${b}: the issuers must differ`);
    if (x.serial === y.serial) err(`cross pair ${a}, ${b}: the serials must differ`);
  }
  return errors;
}

// ---------------------------------------------------------------------------
// The check

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const isObject = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);

function checkMembers(obj, keys, where, err) {
  if (!isObject(obj)) {
    err(`${where}: not a JSON object`);
    return false;
  }
  for (const k of Object.keys(obj)) if (!keys.includes(k)) err(`${where}: unknown member ${k}`);
  for (const k of keys) if (!(k in obj)) err(`${where}: missing member ${k}`);
  return true;
}

// Checks one parsed envelope. Returns the list of error messages (empty
// when every documented property holds). `only`, a set of entry names,
// limits the per-entry checks (the openssl part) to those entries; the
// envelope and the name lists are always checked. The self-test uses it to
// keep each mutant fast; the CLI and CI check every entry. `at` is the
// time `openssl verify -attime` uses: the clock, which only the self-test
// moves (to show that the time is the clock's, not the wall clock's).
export function checkEnvelope(env, { only = null, at = CLOCK } = {}) {
  const errors = checkDocumentedSet();
  const err = (m) => errors.push(m);
  if (!checkMembers(env, TOP_KEYS, 'envelope', err)) return errors;
  if (env.fixture_version !== 1) err('envelope: fixture_version must be 1');
  if (env.kind !== 'tls_test_certificates') err('envelope: kind must be tls_test_certificates');
  if (typeof env.description !== 'string' || !env.description.startsWith('TEST-ONLY')) err('envelope: description must start with TEST-ONLY');
  if (env.generator !== 'scripts/ci/gen-tls-fixtures.mjs') err('envelope: generator must be scripts/ci/gen-tls-fixtures.mjs');
  if (typeof env.openssl_version !== 'string' || !/^OpenSSL 3\./.test(env.openssl_version)) err('envelope: openssl_version must name the OpenSSL 3 release that generated the set');
  if (env.clock !== CLOCK) err(`envelope: clock must be ${CLOCK}`);
  if (env.clock_unix !== CLOCK_UNIX || CLOCK_UNIX !== Date.parse(CLOCK) / 1000) err(`envelope: clock_unix must be ${CLOCK_UNIX}, the clock in Unix seconds (a JSON number)`);
  if (env.sentinel_san !== SENTINEL_SAN) err(`envelope: sentinel_san must be ${SENTINEL_SAN}`);
  if (!Array.isArray(env.certificates) || !Array.isArray(env.key_files)) {
    err('envelope: certificates and key_files must be arrays');
    return errors;
  }
  const names = env.certificates.map((c) => c?.name);
  if (!same(names, EXPECTED_CERTIFICATES.map((c) => c.name))) err(`certificates: names must be exactly ${EXPECTED_CERTIFICATES.map((c) => c.name).join(', ')}, in that order; got ${names.join(', ')}`);
  const keyNames = env.key_files.map((k) => k?.name);
  if (!same(keyNames, EXPECTED_KEY_FILES.map((k) => k.name))) err(`key_files: names must be exactly ${EXPECTED_KEY_FILES.map((k) => k.name).join(', ')}, in that order; got ${keyNames.join(', ')}`);

  const tmp = mkdtempSync(join(tmpdir(), 'check-tls-fixtures-'));
  try {
    const byName = new Map(env.certificates.filter(isObject).map((c) => [c.name, c]));
    const file = (name, text) => {
      const p = join(tmp, name);
      writeFileSync(p, text);
      return p;
    };
    const publicKeyOfKey = (pem, password) => {
      const args = ['pkey', '-pubout', '-in', file('key.pem', pem)];
      if (password !== undefined) args.push('-passin', `pass:${password}`);
      const r = openssl(args);
      return r.status === 0 ? r.out : null;
    };
    for (const exp of EXPECTED_CERTIFICATES) {
      const c = byName.get(exp.name);
      if (!c || (only && !only.has(exp.name))) continue;
      const where = `certificates.${exp.name}`;
      if (!checkMembers(c, exp.role === 'ca' ? CA_KEYS : LEAF_KEYS, where, err)) continue;
      checkCertificate(c, exp, where, err, byName, file, publicKeyOfKey, at);
    }
    for (const pair of CROSS_PAIRS) if (!only || pair.some((n) => only.has(n))) checkCrossPair(pair, byName, file, err);
    const keyByName = new Map(env.key_files.filter(isObject).map((k) => [k.name, k]));
    for (const exp of EXPECTED_KEY_FILES) {
      const k = keyByName.get(exp.name);
      if (!k || (only && !only.has(exp.name))) continue;
      const where = `key_files.${exp.name}`;
      if (!checkMembers(k, exp.password ? [...KEY_FILE_KEYS, 'password'] : KEY_FILE_KEYS, where, err)) continue;
      checkKeyFile(k, exp, where, err, byName, publicKeyOfKey);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
  return errors;
}

function checkCertificate(c, exp, at, err, byName, file, publicKeyOfKey, time) {
  // What the envelope states, against the documented set.
  const stated = {
    role: c.role,
    issuer: c.issuer,
    subject: c.subject,
    key_algorithm: c.key_algorithm,
    serial: c.serial,
    window: [c.not_before, c.not_after],
    is_ca: c.is_ca,
    san: c.san,
    eku: c.eku,
    verify: c.verify,
    key_matches_certificate: exp.role === 'ca' ? null : c.key_matches_certificate,
  };
  for (const [k, v] of Object.entries(stated)) if (!same(v, exp[k])) err(`${at}: ${k} is ${JSON.stringify(v)}, documented ${JSON.stringify(exp[k])}`);
  if (typeof c.description !== 'string' || !c.description.trim()) err(`${at}: description must be a non-empty string`);
  if (typeof c.certificate !== 'string') {
    err(`${at}: certificate must be a string`);
    return;
  }
  const sections = pemSections(c.certificate);
  if (sections.length !== 1 || sections[0].label !== 'CERTIFICATE' || sections[0].pem !== c.certificate || !c.certificate.endsWith('\n')) {
    err(`${at}: certificate must be exactly one CERTIFICATE PEM section ending in a line feed`);
    return;
  }
  if (exp.structural) {
    checkStructural(c, exp, at, err, byName, publicKeyOfKey);
    return;
  }

  // What openssl reads from the certificate, against the documented set.
  const certFile = file(`${exp.name}.crt`, c.certificate);
  const info = openssl(['x509', '-in', certFile, '-noout', '-subject', '-issuer', '-serial', '-startdate', '-enddate', '-dateopt', 'iso_8601', '-nameopt', 'RFC2253']);
  if (info.status !== 0) {
    err(`${at}: openssl cannot read the certificate`);
    return;
  }
  const field = (k) => new RegExp(`^${k}=(.*)$`, 'm').exec(info.out)?.[1] ?? '';
  const read = {
    subject: field('subject'),
    serial: field('serial'),
    window: [isoOf(field('notBefore')), isoOf(field('notAfter'))],
  };
  const issuerSubject = EXPECTED_CERTIFICATES.find((e) => e.name === exp.issuer).subject;
  if (field('issuer') !== issuerSubject) err(`${at}: openssl reads issuer ${JSON.stringify(field('issuer'))}, documented ${JSON.stringify(issuerSubject)} (${exp.issuer})`);
  if (read.subject !== exp.subject) err(`${at}: openssl reads subject ${JSON.stringify(read.subject)}, documented ${JSON.stringify(exp.subject)}`);
  if (read.serial.toLowerCase() !== exp.serial.toLowerCase()) err(`${at}: openssl reads serial ${read.serial}, documented ${exp.serial}`);
  if (!same(read.window, exp.window)) err(`${at}: openssl reads validity ${read.window.join(' to ')}, documented ${exp.window.join(' to ')}`);

  // RFC 5280 4.1.2.5: UTCTime through 2049, GeneralizedTime from 2050.
  const asn1 = openssl(['asn1parse', '-in', certFile]);
  const times = [...asn1.out.matchAll(/prim: (UTCTIME|GENERALIZEDTIME)\s*:(\d+Z)/g)].slice(0, 2).map((m) => m[1]);
  const wantTimes = exp.window.map((t) => (Number(t.slice(0, 4)) < 2050 ? 'UTCTIME' : 'GENERALIZEDTIME'));
  if (!same(times, wantTimes)) err(`${at}: validity encoded as ${times.join(', ')}, RFC 5280 wants ${wantTimes.join(', ')}`);

  const text = openssl(['x509', '-in', certFile, '-noout', '-text']).out;
  if (!/^\s*Version: 3 \(0x2\)/m.test(text)) err(`${at}: not an X.509 version 3 certificate`);
  const alg = keyAlgorithmOf(text);
  if (alg !== exp.key_algorithm) err(`${at}: openssl reads key algorithm ${alg}, documented ${exp.key_algorithm}`);
  // A P-384 issuer signs with SHA-384 (ecdsa-with-SHA384, the pairing of
  // S7b's ECDSA_NISTP384_SHA384), so a regeneration keeps that coverage.
  if (EXPECTED_CERTIFICATES.find((e) => e.name === exp.issuer).key_algorithm === 'P-384') {
    const sig = /Signature Algorithm: (\S+)/.exec(text)?.[1];
    if (sig !== 'ecdsa-with-SHA384') err(`${at}: issued by the P-384 key ${exp.issuer}, signed with ${sig}, documented ecdsa-with-SHA384`);
  }

  const extOut = openssl(['x509', '-in', certFile, '-noout', '-ext', 'subjectAltName,extendedKeyUsage,basicConstraints,keyUsage']).out;
  const exts = extensionsOf(extOut);
  const bc = exts.get('X509v3 Basic Constraints');
  const wantBc = exp.is_ca ? `CA:TRUE, pathlen:${exp.pathlen}` : 'CA:FALSE';
  if (!bc || !bc.critical || bc.value !== wantBc) err(`${at}: basic constraints must be critical with ${wantBc}`);
  const ku = exts.get('X509v3 Key Usage');
  const wantKu = exp.is_ca ? 'Certificate Sign, CRL Sign' : 'Digital Signature';
  if (!ku || !ku.critical || ku.value !== wantKu) err(`${at}: key usage must be critical ${wantKu}`);
  const sanExt = exts.get('X509v3 Subject Alternative Name');
  const san = sanExt ? sansOf(sanExt.value) : null;
  const wantSan = exp.san ? exp.san.map(canonicalSan) : null;
  if (!same(san, wantSan)) err(`${at}: openssl reads subjectAltName ${san ? san.join(', ') : '(none)'}, documented ${wantSan ? wantSan.join(', ') : '(none)'}`);
  const ekuExt = exts.get('X509v3 Extended Key Usage');
  const eku = ekuExt ? ekuExt.value.split(',').map((s) => EKU_NAMES.get(s.trim()) ?? s.trim()) : null;
  if (!same(eku, exp.eku)) err(`${at}: openssl reads extended key usage ${eku ? eku.join(', ') : '(none)'}, documented ${exp.eku ? exp.eku.join(', ') : '(none)'}`);

  // Chain and window at the clock, without the system trust store; a row
  // with `via` gives that intermediate as -untrusted.
  const pemOf = (name) => (typeof byName.get(name)?.certificate === 'string' ? byName.get(name).certificate : null);
  for (const v of exp.verify) {
    const through = v.via ? ` via ${v.via}` : '';
    if (pemOf(v.ca) === null || (v.via && pemOf(v.via) === null)) {
      err(`${at}: cannot verify against ${v.ca}${through}: no such certificate`);
      continue;
    }
    const result = verifyResult(certFile, file(`${v.ca}.anchor.crt`, pemOf(v.ca)), v.via ? file(`${v.via}.via.crt`, pemOf(v.via)) : null, v.purpose, time);
    if (result !== v.result) err(`${at}: openssl verify at ${time} against ${v.ca}${through} (${v.purpose}) gives ${result}, documented ${v.result}`);
  }
  // A CA certified by another: openssl must verify it against the
  // documented issuer (whatever the verify rows say).
  if (exp.role === 'ca' && exp.issuer !== exp.name) {
    if (pemOf(exp.issuer) === null) err(`${at}: cannot verify against its issuer ${exp.issuer}: no such certificate`);
    else {
      const result = verifyResult(certFile, file(`${exp.issuer}.issuer.crt`, pemOf(exp.issuer)), null, 'any', time);
      if (result !== 'ok') err(`${at}: openssl verify at ${time} against its documented issuer ${exp.issuer} gives ${result}, not ok`);
    }
  }

  if (exp.role === 'ca' || !privateKeySectionOk(c, at, err)) return;
  const keyPub = publicKeyOfKey(c.private_key);
  const certPub = openssl(['x509', '-in', certFile, '-noout', '-pubkey']).out;
  if (keyPub === null) err(`${at}: openssl cannot read the private key`);
  else if ((keyPub === certPub) !== exp.key_matches_certificate) err(`${at}: the private key ${keyPub === certPub ? 'matches' : 'does not match'} the certificate, documented ${exp.key_matches_certificate ? 'matching' : 'not matching'}`);
}

// A leaf's private_key is one PRIVATE KEY section ending in a line feed.
function privateKeySectionOk(c, at, err) {
  if (typeof c.private_key !== 'string') {
    err(`${at}: private_key must be a string`);
    return false;
  }
  const keySections = pemSections(c.private_key);
  if (keySections.length !== 1 || keySections[0].label !== 'PRIVATE KEY' || keySections[0].pem !== c.private_key || !c.private_key.endsWith('\n')) {
    err(`${at}: private_key must be exactly one PKCS#8 PRIVATE KEY section ending in a line feed`);
    return false;
  }
  return true;
}

// The structural check of an ML-DSA entry (see the header): the
// certificate's DER against the documented values, no openssl and no
// crypto on ML-DSA.
function checkStructural(c, exp, at, err, byName, publicKeyOfKey) {
  let cert;
  try {
    cert = parseCertificate(derOfPem(c.certificate));
  } catch (e) {
    err(`${at}: the certificate's DER does not parse: ${e.message}`);
    return;
  }
  const issuerExp = EXPECTED_CERTIFICATES.find((e) => e.name === exp.issuer);
  if (cert.version !== 3) err(`${at}: not an X.509 version 3 certificate`);
  if (cert.serial.toLowerCase() !== exp.serial.toLowerCase()) err(`${at}: the DER reads serial ${cert.serial}, documented ${exp.serial}`);
  if (cert.subject.text !== exp.subject) err(`${at}: the DER reads subject ${JSON.stringify(cert.subject.text)}, documented ${JSON.stringify(exp.subject)}`);
  if (cert.issuer.text !== issuerExp.subject) err(`${at}: the DER reads issuer ${JSON.stringify(cert.issuer.text)}, documented ${JSON.stringify(issuerExp.subject)} (${exp.issuer})`);
  if (!cert.subject.utf8 || !cert.issuer.utf8) err(`${at}: the subject and issuer must be UTF8String values`);
  const window = [cert.notBefore.iso, cert.notAfter.iso];
  if (!same(window, exp.window)) err(`${at}: the DER reads validity ${window.join(' to ')}, documented ${exp.window.join(' to ')}`);
  const times = [cert.notBefore.encoding, cert.notAfter.encoding];
  const wantTimes = exp.window.map((t) => (Number(t.slice(0, 4)) < 2050 ? 'UTCTIME' : 'GENERALIZEDTIME'));
  if (!same(times, wantTimes)) err(`${at}: validity encoded as ${times.join(', ')}, RFC 5280 wants ${wantTimes.join(', ')}`);

  // Signature: the issuer's key algorithm, the same inside and outside the
  // TBS, no parameters.
  const wantSig = SIGNATURE_OIDS[issuerExp.key_algorithm];
  if (cert.signatureAlgorithm.oid !== wantSig) err(`${at}: the DER reads signature algorithm ${oidLabel(cert.signatureAlgorithm.oid)}, documented ${oidLabel(wantSig)} (the ${issuerExp.key_algorithm} key of ${exp.issuer})`);
  if (!cert.signatureAlgorithm.der.equals(cert.tbsSignature.der)) err(`${at}: the TBS signature algorithm ${oidLabel(cert.tbsSignature.oid)} differs from the certificate's ${oidLabel(cert.signatureAlgorithm.oid)}`);
  if (cert.signatureAlgorithm.params !== null) err(`${at}: the signature algorithm must have no parameters`);
  if (isMldsa(issuerExp.key_algorithm)) {
    if (cert.signature.length !== SIGNATURE_BYTES[issuerExp.key_algorithm]) err(`${at}: the signature is ${cert.signature.length} bytes, an ${issuerExp.key_algorithm} signature ${SIGNATURE_BYTES[issuerExp.key_algorithm]}`);
  } else {
    // An openssl-made ECDSA CA's signature: node:crypto on P-256 only.
    const issuerPem = byName.get(exp.issuer)?.certificate;
    let ok = false;
    try {
      ok = verifySignature('sha256', cert.tbsDer, createPublicKey(issuerPem), cert.signature);
    } catch {
      ok = false;
    }
    if (!ok) err(`${at}: the ECDSA signature does not verify against ${exp.issuer}'s certificate`);
  }

  // The public key: the entry's algorithm, no parameters, its length.
  const wantKey = KEY_OIDS[exp.key_algorithm];
  if (cert.spki.algorithm.oid !== wantKey) err(`${at}: the DER reads key algorithm ${oidLabel(cert.spki.algorithm.oid)}, documented ${oidLabel(wantKey)}`);
  else if (cert.spki.algorithm.params !== null) err(`${at}: the key algorithm must have no parameters`);
  else if (cert.spki.publicKey.length !== PUBLIC_KEY_BYTES[exp.key_algorithm]) err(`${at}: the public key is ${cert.spki.publicKey.length} bytes, an ${exp.key_algorithm} key ${PUBLIC_KEY_BYTES[exp.key_algorithm]}`);

  // Extensions: exactly the generator's, in its order, with the exact
  // values.
  const wantOids = [EXT.bc, EXT.ku, ...(exp.eku ? [EXT.eku] : []), ...(exp.san ? [EXT.san] : []), EXT.ski, EXT.aki];
  const gotOids = cert.extensions.map((x) => x.oid);
  if (!same(gotOids, wantOids)) err(`${at}: the DER reads the extensions ${gotOids.map((o) => EXT_NAMES.get(o) ?? o).join(', ') || '(none)'}, documented ${wantOids.map((o) => EXT_NAMES.get(o)).join(', ')}`);
  const ext = (oid) => cert.extensions.find((x) => x.oid === oid);
  const hex = (b) => Buffer.from(b).toString('hex');
  const bc = ext(EXT.bc);
  const wantBc = exp.is_ca ? `CA:TRUE, pathlen:${exp.pathlen}` : 'CA:FALSE';
  if (!bc || !bc.critical || hex(bc.value) !== (exp.is_ca ? `30060101ff02010${exp.pathlen}` : '3000')) err(`${at}: basic constraints must be critical with ${wantBc}`);
  const ku = ext(EXT.ku);
  const wantKu = exp.is_ca ? 'Certificate Sign, CRL Sign' : 'Digital Signature';
  if (!ku || !ku.critical || hex(ku.value) !== (exp.is_ca ? '03020106' : '03020780')) err(`${at}: key usage must be critical ${wantKu}`);
  const ekuExt = ext(EXT.eku);
  let eku = null;
  if (ekuExt) {
    try {
      const buf = Buffer.from(ekuExt.value);
      eku = derChildren(buf, derExpect(derRead(buf, 0), 0x30, 'ExtKeyUsageSyntax')).map((n) => EKU_OIDS.get(oidOf(n)) ?? oidOf(n));
    } catch (e) {
      eku = [`(unreadable: ${e.message})`];
    }
  }
  if (!same(eku, exp.eku) || (ekuExt && ekuExt.critical)) err(`${at}: the DER reads extended key usage ${eku ? eku.join(', ') : '(none)'}${ekuExt?.critical ? ' (critical)' : ''}, documented ${exp.eku ? exp.eku.join(', ') : '(none)'}, not critical`);
  const sanExt = ext(EXT.san);
  let san = null;
  if (sanExt) {
    try {
      san = sansOfDer(sanExt.value);
    } catch (e) {
      san = [`(unreadable: ${e.message})`];
    }
  }
  const wantSan = exp.san ? exp.san.map(canonicalSan) : null;
  if (!same(san, wantSan) || (sanExt && sanExt.critical)) err(`${at}: the DER reads subjectAltName ${san ? san.join(', ') : '(none)'}${sanExt?.critical ? ' (critical)' : ''}, documented ${wantSan ? wantSan.join(', ') : '(none)'}, not critical`);
  // Key identifiers: the SKI is the SHA-1 of the public key; the AKI is
  // the issuer certificate's SKI (keyIdentifier only), read from its DER.
  const ski = ext(EXT.ski);
  const wantSki = `0414${createHash('sha1').update(cert.spki.publicKey).digest('hex')}`;
  if (!ski || ski.critical || hex(ski.value) !== wantSki) err(`${at}: the subject key identifier must be the SHA-1 of the public key, not critical`);
  let keyId = null;
  try {
    const issuerCert = exp.issuer === exp.name ? cert : parseCertificate(derOfPem(byName.get(exp.issuer)?.certificate ?? ''));
    const issuerSki = issuerCert.extensions.find((x) => x.oid === EXT.ski)?.value;
    if (!issuerSki) throw new Error('it has no subject key identifier');
    const buf = Buffer.from(issuerSki);
    keyId = derExpect(derRead(buf, 0), 0x04, 'SubjectKeyIdentifier').body;
    if (keyId.length !== 20) throw new Error(`its key identifier is ${keyId.length} bytes, not 20`);
  } catch (e) {
    err(`${at}: cannot read the key identifier of its issuer ${exp.issuer}: ${e.message}`);
  }
  // AuthorityKeyIdentifier ::= SEQUENCE { [0] keyIdentifier } (20 bytes).
  const aki = ext(EXT.aki);
  if (keyId && (!aki || aki.critical || hex(aki.value) !== `30168014${hex(keyId)}`)) err(`${at}: the authority key identifier must be the subject key identifier of ${exp.issuer}'s certificate alone, not critical`);

  if (exp.role === 'ca' || !privateKeySectionOk(c, at, err)) return;
  let key;
  try {
    key = parsePrivateKeyInfo(derOfPem(c.private_key));
  } catch (e) {
    err(`${at}: the private key's DER does not parse as PKCS#8: ${e.message}`);
    return;
  }
  if (key.algorithm.oid !== wantKey) err(`${at}: the DER reads private key algorithm ${oidLabel(key.algorithm.oid)}, documented ${oidLabel(wantKey)}`);
  else if (key.algorithm.params !== null) err(`${at}: the private key algorithm must have no parameters`);
  else if (isMldsa(exp.key_algorithm)) {
    // The seed form (RFC 9881: [0] IMPLICIT OCTET STRING of 32 bytes), as
    // the generator's library writes it. Its match to the certificate is
    // verified at generation time only.
    if (key.privateKey.length !== 34 || key.privateKey[0] !== 0x80 || key.privateKey[1] !== 0x20) err(`${at}: the ML-DSA private key must be its 32-byte seed ([0] IMPLICIT OCTET STRING)`);
  } else {
    // Ed25519 (not ML-DSA): openssl reads the key's public key, which must
    // be the certificate's SubjectPublicKeyInfo.
    const keyPub = publicKeyOfKey(c.private_key);
    if (keyPub === null) err(`${at}: openssl cannot read the private key`);
    else if (derOfPem(keyPub).equals(cert.spki.der) !== exp.key_matches_certificate) err(`${at}: the private key ${exp.key_matches_certificate ? 'does not match' : 'matches'} the certificate, documented ${exp.key_matches_certificate ? 'matching' : 'not matching'}`);
  }
}

// `openssl verify -attime` of certFile against the one anchor in caFile,
// with untrustedFile (or none) as -untrusted: ok or the error's name.
function verifyResult(certFile, caFile, untrustedFile, purpose, time) {
  const untrusted = untrustedFile ? ['-untrusted', untrustedFile] : [];
  const r = openssl(['verify', '-no-CApath', '-no-CAstore', '-CAfile', caFile, ...untrusted, '-attime', epoch(time), '-x509_strict', '-purpose', purpose, certFile]);
  if (r.status === 0 && /: OK$/m.test(r.out)) return 'ok';
  const code = Number(/error (\d+) at/.exec(r.out + r.err)?.[1]);
  return VERIFY_CODES.get(code) ?? `openssl error ${Number.isNaN(code) ? '?' : code}`;
}

// The two certificates of a cross-certified intermediate, as openssl reads
// them: the same subject and public key, another issuer and serial.
function checkCrossPair([a, b], byName, file, err) {
  const read = (name) => {
    const pem = byName.get(name)?.certificate;
    if (typeof pem !== 'string') return null;
    const f = file(`${name}.cross.crt`, pem);
    const info = openssl(['x509', '-in', f, '-noout', '-subject', '-issuer', '-serial', '-nameopt', 'RFC2253']);
    const key = openssl(['x509', '-in', f, '-noout', '-pubkey']);
    if (info.status !== 0 || key.status !== 0) return null;
    const field = (k) => new RegExp(`^${k}=(.*)$`, 'm').exec(info.out)?.[1] ?? '';
    return { subject: field('subject'), issuer: field('issuer'), serial: field('serial').toLowerCase(), key: key.out };
  };
  const x = read(a);
  const y = read(b);
  const where = `cross pair ${a}, ${b}`;
  if (!x || !y) {
    err(`${where}: openssl cannot read both certificates`);
    return;
  }
  if (x.subject !== y.subject) err(`${where}: openssl reads the subjects ${JSON.stringify(x.subject)} and ${JSON.stringify(y.subject)}, documented equal`);
  if (x.key !== y.key) err(`${where}: openssl reads two public keys, documented the same key`);
  if (x.issuer === y.issuer) err(`${where}: openssl reads the same issuer ${JSON.stringify(x.issuer)}, documented different issuers`);
  if (x.serial === y.serial) err(`${where}: openssl reads the same serial ${x.serial}, documented different serials`);
}

function checkKeyFile(k, exp, at, err, byName, publicKeyOfKey) {
  if (k.derived_from !== exp.derived_from) err(`${at}: derived_from is ${JSON.stringify(k.derived_from)}, documented ${exp.derived_from}`);
  for (const f of ['description', 'expected']) if (typeof k[f] !== 'string' || !k[f].trim()) err(`${at}: ${f} must be a non-empty string`);
  if (exp.password && (typeof k.password !== 'string' || k.password.length < 8)) err(`${at}: password must be a string of at least 8 characters`);
  if (typeof k.private_key !== 'string') {
    err(`${at}: private_key must be a string`);
    return;
  }
  const text = k.private_key;
  const sections = pemSections(text);
  const labels = sections.map((s) => s.label);
  if (!same(labels, exp.labels)) err(`${at}: PEM labels are ${labels.join(', ') || '(none)'}, documented ${exp.labels.join(', ')}`);
  if (!sections.length) return;
  const before = text.slice(0, sections[0].start);
  const after = text.slice(sections[sections.length - 1].end);
  const between = sections.slice(1).some((s, i) => s.start !== sections[i].end);
  if (Boolean(before.trim()) !== exp.before) err(`${at}: ${exp.before ? 'needs' : 'has'} text before the first section`);
  if (Boolean(after.trim()) !== exp.after) err(`${at}: ${exp.after ? 'needs' : 'has'} text after the last section`);
  if (between) err(`${at}: has text between sections`);
  if ((before && !before.endsWith('\n')) || !text.endsWith('\n')) err(`${at}: every line must end in a line feed`);
  const source = byName.get(exp.derived_from);
  const sourcePub = typeof source?.private_key === 'string' ? publicKeyOfKey(source.private_key) : null;
  if (sourcePub === null) {
    err(`${at}: cannot read the private key of ${exp.derived_from}`);
    return;
  }
  for (const [i, s] of sections.entries()) {
    const pub = publicKeyOfKey(s.pem, exp.password ? k.password : undefined);
    if (pub !== sourcePub) err(`${at}: section ${i + 1} does not hold the private key of ${exp.derived_from}`);
    if (!exp.password) continue;
    const objects = [...openssl(['asn1parse'], s.pem).out.matchAll(/prim: OBJECT\s*:(\S+)/g)].map((m) => m[1]);
    if (objects[0] !== 'PBES2' || objects[1] !== 'PBKDF2' || !objects.includes('aes-256-cbc')) err(`${at}: section ${i + 1} is not PBES2 with PBKDF2 and aes-256-cbc (openssl asn1parse reads ${objects.join(', ') || 'no object'})`);
    const wrong = `not ${k.password}`;
    if (publicKeyOfKey(s.pem, wrong) !== null || publicKeyOfKey(s.pem, '') !== null) err(`${at}: section ${i + 1} decrypts with a wrong or empty password: it is not encrypted`);
  }
}

// The directory holds exactly the documented file.
export function checkDirectory(dir) {
  const entries = readdirSync(dir).sort();
  return same(entries, [TLS_FILE]) ? [] : [`${TLS_DIR}: must hold exactly ${TLS_FILE}; holds ${entries.join(', ') || '(nothing)'}`];
}

export function checkRoot(root) {
  const dir = join(root, TLS_DIR);
  let errors;
  try {
    errors = checkDirectory(dir);
  } catch (e) {
    return [`${TLS_DIR}: cannot list: ${e.code ?? e.message}`];
  }
  let env;
  try {
    env = JSON.parse(readFileSync(join(dir, TLS_FILE), 'utf8'));
  } catch (e) {
    return [...errors, `${TLS_DIR}/${TLS_FILE}: cannot read as JSON: ${e.code ?? e.message}`];
  }
  return [...errors, ...checkEnvelope(env).map((m) => `${TLS_DIR}/${TLS_FILE}: ${m}`)];
}

function main(argv) {
  let root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--root' && i + 1 < argv.length) root = resolve(argv[++i]);
    else {
      console.error(`usage: check-tls-fixtures.mjs [--root DIR] (unknown argument ${JSON.stringify(argv[i])})`);
      return 2;
    }
  }
  const version = opensslVersion();
  if (!version) {
    console.error('check-tls-fixtures: the openssl command line tool is not on PATH');
    return 2;
  }
  const errors = checkRoot(root);
  for (const e of errors) console.error(e);
  if (errors.length) return 1;
  console.log(`check-tls-fixtures: ${EXPECTED_CERTIFICATES.length} certificates and ${EXPECTED_KEY_FILES.length} key files hold their documented properties (${version})`);
  return 0;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exitCode = main(process.argv.slice(2));
