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
// pair, is an entry of the right kind.
// Errors exit 1, one per line. Usage errors and a missing openssl exit 2.
// Needs Node (>=20) and the openssl command line tool (OpenSSL 3), no
// network, no dependencies.

import { spawnSync } from 'node:child_process';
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
    if (e.role === 'ca' && e.issuer !== e.name && !e.verify.some((v) => v.ca === e.issuer && !v.via && v.result === 'ok')) err(`${e.name}: a CA certified by ${e.issuer} must verify ok against it`);
    for (const v of e.verify) {
      const row = JSON.stringify(v);
      if (!same(Object.keys(v), VERIFY_ROW_KEYS.filter((k) => k !== 'via' || 'via' in v))) err(`${e.name}: verify row ${row} must have the members ${VERIFY_ROW_KEYS.join(', ')} (via optional), in that order`);
      if (!isCa(v.ca)) err(`${e.name}: verify row ${row} names ${v.ca}, which is not a CA entry`);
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

  if (exp.role === 'ca') return;
  if (typeof c.private_key !== 'string') {
    err(`${at}: private_key must be a string`);
    return;
  }
  const keySections = pemSections(c.private_key);
  if (keySections.length !== 1 || keySections[0].label !== 'PRIVATE KEY' || keySections[0].pem !== c.private_key || !c.private_key.endsWith('\n')) {
    err(`${at}: private_key must be exactly one PKCS#8 PRIVATE KEY section ending in a line feed`);
    return;
  }
  const keyPub = publicKeyOfKey(c.private_key);
  const certPub = openssl(['x509', '-in', certFile, '-noout', '-pubkey']).out;
  if (keyPub === null) err(`${at}: openssl cannot read the private key`);
  else if ((keyPub === certPub) !== exp.key_matches_certificate) err(`${at}: the private key ${keyPub === certPub ? 'matches' : 'does not match'} the certificate, documented ${exp.key_matches_certificate ? 'matching' : 'not matching'}`);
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
