// Self-test for check-tls-fixtures.mjs and gen-tls-fixtures.mjs:
//   node --test scripts/ci/check-tls-fixtures.test.mjs
//
// Needs Node and the openssl command line tool (OpenSSL 3); no network.
// The committed fixture file must pass the full check. Each mutant is a
// copy of the committed envelope (or of the _tls directory) with one
// documented property broken, either in what the envelope states or in the
// PEM it holds (a certificate or key swapped for another entry's, or one
// issued here by a look-alike CA), and the check must report that
// property. A fresh generation must pass the same check and equal the
// committed envelope once the PEM values and openssl_version are masked.
// The ML-DSA entries are checked by structure (their DER), so their mutants
// are made by patching the DER of the committed PEM. The generator's Python
// step needs python3 with cryptography==50.0.1, a generator-only
// requirement CI does not install: the fresh generation takes the committed
// ML-DSA PEMs as the Python step's answer (its request is still checked),
// always, and the tests that run the step exist only with
// SKYOAUTH_TLS_MLDSA_PYTHON=1 (named "[opt-in: ...]"; then a missing python3
// or module fails them). No test is ever skipped.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createPrivateKey } from 'node:crypto';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { CLOCK, CROSS_PAIRS, EXPECTED_CERTIFICATES, EXPECTED_KEY_FILES, KEY_OIDS, SENTINEL_SAN, SIGNATURE_OIDS, TLS_DIR, TLS_FILE, canonicalIp, checkDirectory, checkDocumentedSet, checkEnvelope, checkRoot, derChildren, derOfPem, derRead, oidOf, opensslVersion, parseCertificate, parsePrivateKeyInfo, pemSections } from './check-tls-fixtures.mjs';
import { MLDSA_REQUIREMENT, MLDSA_SCRIPT, checkMldsaRequirement, generate, runMldsaStep } from './gen-tls-fixtures.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..', '..');
const SCRIPT = join(HERE, 'check-tls-fixtures.mjs');
const COMMITTED = JSON.parse(readFileSync(join(ROOT, TLS_DIR, TLS_FILE), 'utf8'));
const TOP = mkdtempSync(join(tmpdir(), 'check-tls-fixtures-test-'));
after(() => rmSync(TOP, { recursive: true, force: true }));

// The generator's Python step (gen-tls-mldsa.py) needs python3 with
// cryptography==50.0.1, a GENERATOR-only requirement that CI never
// installs. The tests of the step itself are therefore opt-in: they exist
// only with SKYOAUTH_TLS_MLDSA_PYTHON=1 (their names say so), and then a
// missing python3 or module FAILS them (never skips). Every other test,
// CI's included, runs always, with the committed ML-DSA PEMs standing in
// for the Python step's answer (its request is still checked field by
// field).
const PYTHON_OPT_IN = process.env.SKYOAUTH_TLS_MLDSA_PYTHON === '1';
const OPT_IN = '[opt-in: SKYOAUTH_TLS_MLDSA_PYTHON=1]';

const copy = () => structuredClone(COMMITTED);
const cert = (env, name) => env.certificates.find((c) => c.name === name);
const keyFile = (env, name) => env.key_files.find((k) => k.name === name);

// Applies `mutate` to a copy and checks the entries named in `only`.
function mutant(only, mutate) {
  const env = copy();
  mutate(env);
  return checkEnvelope(env, { only: new Set(only) });
}

function assertReports(errors, ...patterns) {
  assert.ok(errors.length > 0, 'the mutant passed the check');
  for (const p of patterns) assert.ok(errors.some((e) => p.test(e)), `no error matches ${p}:\n${errors.join('\n')}`);
}

// openssl run in a fresh directory under TOP; each call must succeed.
function opensslIn(prefix) {
  const dir = mkdtempSync(join(TOP, prefix));
  const run = (...args) => {
    const r = spawnSync('openssl', args, { cwd: dir, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    return r.stdout;
  };
  return { dir, run };
}

// A certificate for client_ed25519's key, subject and serial, issued by a
// look-alike client CA (same name, another key) with these extension lines;
// none makes a version 1 certificate.
function forgeClient(prefix, ext) {
  const { dir, run } = opensslIn(prefix);
  writeFileSync(join(dir, 'leaf.key'), cert(COMMITTED, 'client_ed25519').private_key);
  run('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', 'ca.key');
  run('req', '-x509', '-new', '-key', 'ca.key', '-subj', '/CN=skyoauth TEST-ONLY client CA', '-days', '36500', '-out', 'ca.crt');
  run('req', '-new', '-key', 'leaf.key', '-subj', '/CN=skyoauth TEST-ONLY operator client Ed25519', '-out', 'leaf.csr');
  const extArgs = [];
  if (ext !== null) {
    writeFileSync(join(dir, 'ext'), `${ext.join('\n')}\n`);
    extArgs.push('-extfile', 'ext');
  }
  run('x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-set_serial', '0x3001', '-days', '36500', ...extArgs, '-out', 'leaf.crt');
  return readFileSync(join(dir, 'leaf.crt'), 'utf8');
}

// A self-signed P-256 CA certificate with this subject CN, serial (hex)
// and basic constraints: a look-alike of a documented CA with another key.
function forgeCa(prefix, cn, serial, bc) {
  const { dir, run } = opensslIn(prefix);
  writeFileSync(join(dir, 'req.cnf'), `[req]\ndistinguished_name = dn\nprompt = no\nx509_extensions = ext\n[dn]\nCN = ${cn}\n[ext]\nbasicConstraints = ${bc}\nkeyUsage = critical,keyCertSign,cRLSign\nsubjectKeyIdentifier = hash\n`);
  run('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', 'ca.key');
  run('req', '-x509', '-new', '-config', 'req.cnf', '-key', 'ca.key', '-set_serial', `0x${serial}`, '-days', '36500', '-out', 'ca.crt');
  return readFileSync(join(dir, 'ca.crt'), 'utf8');
}

// client_ed25519's key, encrypted by openssl pkcs8 with this cipher and
// password.
function encryptClientKey(prefix, cipher, password) {
  const { dir, run } = opensslIn(prefix);
  writeFileSync(join(dir, 'k.pem'), cert(COMMITTED, 'client_ed25519').private_key);
  return run('pkcs8', '-topk8', '-in', 'k.pem', '-v2', cipher, '-passout', `pass:${password}`);
}

test('openssl 3 is on PATH (the check needs it)', () => {
  const v = opensslVersion();
  assert.ok(v, 'the openssl command line tool is not on PATH');
  assert.match(v, /^OpenSSL 3\./);
});

describe('the committed fixtures', () => {
  test('hold every documented property', () => {
    assert.deepEqual(checkRoot(ROOT), []);
  });

  test('the CLI exits 0 on them', () => {
    const r = spawnSync(process.execPath, [SCRIPT, '--root', ROOT], { encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /41 certificates and 6 key files hold their documented properties/);
  });

  test('the documented set is the one the proposals ask for', () => {
    assert.deepEqual(
      EXPECTED_CERTIFICATES.map((c) => c.name),
      [
        'server_ca',
        'client_ca',
        'unrelated_ca',
        'client_ca_2',
        'client_ca_rsa',
        'client_ca_p384',
        'cross_root_a',
        'cross_root_b',
        'client_cross_ca',
        'client_cross_ca_by_b',
        'client_ca_mldsa65',
        'server_localhost',
        'server_localhost_ed25519',
        'server_sentinel',
        'server_wrong_name',
        'server_unrelated_ca',
        'server_cn_only',
        'server_expired',
        'server_not_yet_valid',
        'server_localhost_p521',
        'client_ed25519',
        'client_p256',
        'client_p384',
        'client_rsa2048',
        'client_p521',
        'client_ed25519_mismatched_key',
        'client_expired',
        'client_unrelated_ca',
        'client_ca2_ed25519',
        'client_rsa_ca_ed25519',
        'client_rsa_ca_p256',
        'client_p384_ca_ed25519',
        'client_p384_ca_p256',
        'client_cross_leaf',
        'client_rsa8192',
        'server_localhost_rsa8192',
        'client_mldsa44',
        'client_mldsa65',
        'client_mldsa87',
        'client_ed25519_mldsa_ca',
        'server_localhost_mldsa65',
      ],
    );
    assert.deepEqual(
      EXPECTED_CERTIFICATES.map((c) => `${c.name} ${c.serial}`).filter((x) => /^(client_ca_2|client_ca_rsa|client_ca_p384|cross_root_|client_cross_ca|client_ca_mldsa65|client_expired|client_unrelated_ca|client_ca2_|client_rsa_ca_|client_p384_ca_|client_cross_leaf|client_rsa8192|server_localhost_rsa8192|client_mldsa|client_ed25519_mldsa_ca|server_localhost_mldsa65)/.test(x)),
      ['client_ca_2 1004', 'client_ca_rsa 1005', 'client_ca_p384 1006', 'cross_root_a 1007', 'cross_root_b 1008', 'client_cross_ca 1009', 'client_cross_ca_by_b 1010', 'client_ca_mldsa65 1011', 'client_expired 3006', 'client_unrelated_ca 3007', 'client_ca2_ed25519 3008', 'client_rsa_ca_ed25519 3009', 'client_rsa_ca_p256 3010', 'client_p384_ca_ed25519 3011', 'client_p384_ca_p256 3012', 'client_cross_leaf 3013', 'client_rsa8192 3014', 'server_localhost_rsa8192 2010', 'client_mldsa44 3015', 'client_mldsa65 3016', 'client_mldsa87 3017', 'client_ed25519_mldsa_ca 3018', 'server_localhost_mldsa65 2011'],
    );
    const ent = (n) => EXPECTED_CERTIFICATES.find((e) => e.name === n);
    assert.deepEqual(
      EXPECTED_CERTIFICATES.filter((e) => e.role === 'ca').map((e) => [e.name, e.key_algorithm, e.pathlen, e.issuer]),
      [
        ['server_ca', 'P-256', 0, 'server_ca'],
        ['client_ca', 'P-256', 0, 'client_ca'],
        ['unrelated_ca', 'P-256', 0, 'unrelated_ca'],
        ['client_ca_2', 'P-256', 0, 'client_ca_2'],
        ['client_ca_rsa', 'RSA-2048', 0, 'client_ca_rsa'],
        ['client_ca_p384', 'P-384', 0, 'client_ca_p384'],
        ['cross_root_a', 'P-256', 1, 'cross_root_a'],
        ['cross_root_b', 'P-256', 1, 'cross_root_b'],
        ['client_cross_ca', 'P-256', 0, 'cross_root_a'],
        ['client_cross_ca_by_b', 'P-256', 0, 'cross_root_b'],
        ['client_ca_mldsa65', 'ML-DSA-65', 0, 'client_ca_mldsa65'],
      ],
    );
    // The ML-DSA entries: checked by structure, no openssl verify rows.
    assert.deepEqual(
      EXPECTED_CERTIFICATES.filter((e) => e.structural).map((e) => [e.name, e.role, e.key_algorithm, e.issuer, e.verify.length]),
      [
        ['client_ca_mldsa65', 'ca', 'ML-DSA-65', 'client_ca_mldsa65', 0],
        ['client_mldsa44', 'client', 'ML-DSA-44', 'client_ca', 0],
        ['client_mldsa65', 'client', 'ML-DSA-65', 'client_ca', 0],
        ['client_mldsa87', 'client', 'ML-DSA-87', 'client_ca', 0],
        ['client_ed25519_mldsa_ca', 'client', 'Ed25519', 'client_ca_mldsa65', 0],
        ['server_localhost_mldsa65', 'server', 'ML-DSA-65', 'server_ca', 0],
      ],
    );
    assert.ok(EXPECTED_CERTIFICATES.filter((e) => !e.structural).every((e) => e.verify.length > 0));
    assert.deepEqual(ent('server_localhost_mldsa65').san, ent('server_localhost').san);
    assert.deepEqual(KEY_OIDS, { 'ML-DSA-44': '2.16.840.1.101.3.4.3.17', 'ML-DSA-65': '2.16.840.1.101.3.4.3.18', 'ML-DSA-87': '2.16.840.1.101.3.4.3.19', Ed25519: '1.3.101.112' });
    assert.equal(SIGNATURE_OIDS['P-256'], '1.2.840.10045.4.3.2');
    assert.deepEqual(CROSS_PAIRS, [['client_cross_ca', 'client_cross_ca_by_b']]);
    assert.equal(ent('client_cross_ca').subject, ent('client_cross_ca_by_b').subject);
    assert.deepEqual(ent('client_cross_leaf').verify.filter((v) => v.via), [
      { ca: 'cross_root_a', via: 'client_cross_ca', purpose: 'sslclient', result: 'ok' },
      { ca: 'cross_root_b', via: 'client_cross_ca_by_b', purpose: 'sslclient', result: 'ok' },
    ]);
    assert.equal(ent('client_rsa8192').key_algorithm, 'RSA-8192');
    assert.equal(ent('server_localhost_rsa8192').key_algorithm, 'RSA-8192');
    assert.deepEqual(ent('server_localhost_rsa8192').san, ent('server_localhost').san);
    assert.deepEqual(
      EXPECTED_KEY_FILES.map((k) => k.name),
      ['client_p256_sec1', 'client_rsa2048_pkcs1', 'client_ed25519_encrypted', 'client_ed25519_two_sections', 'client_ed25519_text_before', 'client_ed25519_text_after'],
    );
    assert.equal(CLOCK, '2026-06-01T00:00:00Z');
    const window = (n) => {
      const c = EXPECTED_CERTIFICATES.find((e) => e.name === n);
      return c.window.join(' ');
    };
    assert.equal(window('server_localhost'), '2026-01-01T00:00:00Z 2126-01-01T00:00:00Z');
    assert.equal(window('server_ca'), '2026-01-01T00:00:00Z 2126-01-01T00:00:00Z');
    assert.equal(window('server_expired'), '2026-01-01T00:00:00Z 2026-02-01T00:00:00Z');
    assert.equal(window('client_expired'), '2026-01-01T00:00:00Z 2026-02-01T00:00:00Z');
    assert.equal(window('cross_root_a'), '2026-01-01T00:00:00Z 2126-01-01T00:00:00Z');
    assert.equal(window('server_not_yet_valid'), '2125-01-01T00:00:00Z 2126-01-01T00:00:00Z');
    assert.ok(SENTINEL_SAN.endsWith('.invalid'));
  });

  test('the documented set refers only to entries it holds', () => {
    assert.deepEqual(checkDocumentedSet(), []);
  });

  test('no CA entry carries a private key, the cross pair included', () => {
    for (const c of COMMITTED.certificates) if (c.role === 'ca') assert.ok(!('private_key' in c), c.name);
  });

  test('every private key is registered as a secret of the transcript check', async () => {
    const { secretsFromFile } = await import('../demo/transcript.mjs');
    const secrets = secretsFromFile(join(ROOT, TLS_DIR, TLS_FILE));
    const values = new Set(secrets.values());
    for (const c of COMMITTED.certificates) if (c.private_key) assert.ok(values.has(c.private_key), c.name);
    for (const k of COMMITTED.key_files) assert.ok(values.has(k.private_key), k.name);
  });
});

// What the demo transcript check (CI's --secret-file) finds of the TLS
// keys: the whole PEM text (also by its PEM rule), each base64 body line of
// 8 or more characters, the joined body, the DER bytes as hex in either
// case and as base64url, and the password; and of a hex seed, its
// upper-case hex, base64 (padded and not) and base64url forms. What it does
// not find as the key's value: a piece of the body shorter than a line, and
// a part of the DER such as the private scalar, in hex or base64.
// README.md, scripts/demo/README.md, the layout doc and the ci.yml and
// demo.yml comments say exactly this; if the check changes, change them
// with this test.
test('the transcript check finds a TLS key in the forms the docs name, and a hex seed in its encodings', async () => {
  const { validateTranscript, secretsFromFile, secretVariants } = await import('../demo/transcript.mjs');
  const secrets = secretsFromFile(join(ROOT, TLS_DIR, TLS_FILE));
  const found = (text, withSecrets = secrets) => validateTranscript(Buffer.from(`${JSON.stringify({ step: 0, type: 'output', text })}\n`), { secrets: withSecrets }).errors.map((e) => e.message);
  const sorted = (xs) => [...new Set(xs)].sort();
  // A key of several body lines (64, 64 and 56 characters), so a middle
  // line is neither the first nor the joined body.
  const key = cert(COMMITTED, 'client_p256').private_key;
  const lines = key.split('\n').filter((l) => l && !l.startsWith('-----'));
  assert.deepEqual(lines.map((l) => l.length), [64, 64, 56]);
  const body = lines.join('');
  const der = Buffer.from(body, 'base64');
  assert.match(body, /[+/]/, 'the DER in base64url differs from the body');
  assert.deepEqual(sorted(secretVariants(key)), sorted([key, JSON.stringify(key).slice(1, -1), ...lines, body, der.toString('hex'), der.toString('hex').toUpperCase(), der.toString('base64url')]));
  assert.ok(found(key).some((m) => /PEM block/.test(m)) && found(key).some((m) => /the value of tls\.test-key\.json certificates\[\d+\]\.private_key/.test(m)), found(key).join('\n'));
  assert.ok(found(keyFile(COMMITTED, 'client_ed25519_encrypted').password).some((m) => /key_files\[\d+\]\.password/.test(m)));
  const valueRe = /the value of tls\.test-key\.json/;
  for (const [what, text] of [
    ['the first body line', lines[0]],
    ['a middle body line', lines[1]],
    ['the last body line', lines[2]],
    ['a PEM error quoting a middle body line', `error: ${JSON.stringify(lines[1])}`],
    ['the joined body', body],
    ['the DER bytes as lower-case hex', der.toString('hex')],
    ['the DER bytes as upper-case hex', der.toString('hex').toUpperCase()],
    ['the DER bytes as base64url', der.toString('base64url')],
  ]) {
    assert.match(found(text).join('\n'), valueRe, what);
  }
  // Not found as the key's value, and the docs say so: a piece shorter than
  // a line, one across two lines that holds no whole line, and the private
  // scalar (DER bytes 36 to 67) in hex or base64: each passes the check
  // entirely (a generic shape rule could still refuse a longer one).
  const scalar = der.subarray(36, 68);
  assert.equal(scalar.toString('base64url'), createPrivateKey(key).export({ format: 'jwk' }).d, 'the private scalar');
  for (const [what, text] of [
    ['a 7-character piece', lines[1].slice(0, 7)],
    ['a piece across two lines', lines[0].slice(32) + lines[1].slice(0, 32)],
    ['the private scalar in hex', scalar.toString('hex')],
    ['the private scalar in base64', scalar.toString('base64')],
  ]) {
    assert.deepEqual(found(text), [], what);
  }
  // A hex seed (from another key file): its other encodings are found too.
  // Its base64 holds + and / and ends in ==, so the padded and unpadded
  // base64 and the base64url forms all differ.
  const dir = mkdtempSync(join(TOP, 'seed-'));
  const seed = '2dbacafedf0e13ebde07534e9f8ad8d7';
  writeFileSync(join(dir, 'seed.test-key.json'), JSON.stringify({ seed }));
  const seedSecrets = secretsFromFile(join(dir, 'seed.test-key.json'));
  const bytes = Buffer.from(seed, 'hex');
  const b64 = bytes.toString('base64');
  assert.match(b64, /^(?=.*\+)(?=.*\/).*==$/);
  const forms = [seed, seed.toUpperCase(), b64, b64.slice(0, -2), bytes.toString('base64url')];
  assert.deepEqual(secretVariants(seed), forms);
  for (const form of forms) assert.match(found(form, seedSecrets).join('\n'), /the value of seed\.test-key\.json/, form);
});

// The committed ML-DSA PEMs as the Python step's answer to a request.
const committedMldsa = (request) => Object.fromEntries(request.entries.map((e) => [e.name, e.role === 'ca' ? { certificate: cert(COMMITTED, e.name).certificate } : { certificate: cert(COMMITTED, e.name).certificate, private_key: cert(COMMITTED, e.name).private_key }]));

describe('a fresh generation', () => {
  const requests = [];
  const fresh = generate({
    mldsa: (request) => {
      requests.push(structuredClone(request));
      return PYTHON_OPT_IN ? runMldsaStep(request) : committedMldsa(request);
    },
  });
  if (!PYTHON_OPT_IN) test('holds every documented property, the committed ML-DSA PEMs standing in for the Python step (exactly 8 errors, the leaves the fresh CAs did not sign)', () => {
    const errors = checkEnvelope(fresh);
    // The committed ML-DSA PEMs stand in for the Python step's answer: the
    // fresh client_ca and server_ca did not sign the committed leaves they
    // issue, and that (their signature and authority key identifier) is
    // all the check may report.
    const byName = new Map(EXPECTED_CERTIFICATES.map((e) => [e.name, e]));
    const unlinked = EXPECTED_CERTIFICATES.filter((e) => e.structural && !byName.get(e.issuer).structural);
    assert.deepEqual(unlinked.map((e) => e.name), ['client_mldsa44', 'client_mldsa65', 'client_mldsa87', 'server_localhost_mldsa65']);
    assert.deepEqual(
      errors,
      unlinked.flatMap((e) => [`certificates.${e.name}: the ECDSA signature does not verify against ${e.issuer}'s certificate`, `certificates.${e.name}: the authority key identifier must be the subject key identifier of ${e.issuer}'s certificate alone, not critical`]),
    );
  });
  test('asks the Python step once for exactly the ML-DSA entries, with their documented properties', () => {
    assert.equal(requests.length, 1);
    const [request] = requests;
    assert.deepEqual(Object.keys(request.issuers), ['client_ca', 'server_ca']);
    for (const paths of Object.values(request.issuers)) assert.deepEqual(Object.keys(paths), ['key', 'certificate']);
    const want = EXPECTED_CERTIFICATES.filter((e) => e.structural).map((e) => ({
      name: e.name,
      role: e.role,
      cn: e.subject.replace(/^CN=/, ''),
      serial: e.serial,
      not_before: e.window[0],
      not_after: e.window[1],
      key_algorithm: e.key_algorithm,
      issuer: e.issuer,
      pathlen: e.role === 'ca' ? e.pathlen : null,
      san: e.san,
      eku: e.eku,
    }));
    assert.deepEqual(request.entries, want);
  });
  if (PYTHON_OPT_IN) test(`${OPT_IN} a fresh generation with the real Python step holds every documented property and makes new ML-DSA keys and certificates`, () => {
    assert.deepEqual(checkEnvelope(fresh), []);
    assert.notEqual(cert(fresh, 'client_mldsa65').private_key, cert(COMMITTED, 'client_mldsa65').private_key);
    assert.notEqual(cert(fresh, 'client_ca_mldsa65').certificate, cert(COMMITTED, 'client_ca_mldsa65').certificate);
  });
  test('equals the committed envelope but for the PEM values and openssl_version', () => {
    const mask = (env) =>
      JSON.parse(JSON.stringify(env), (k, v) => (k === 'certificate' || k === 'private_key' ? '<pem>' : k === 'openssl_version' ? '<version>' : v));
    assert.deepEqual(mask(fresh), mask(COMMITTED));
  });
  test('makes new keys (nothing is byte-reproducible but the masked text)', () => {
    assert.notEqual(cert(fresh, 'server_localhost').private_key, cert(COMMITTED, 'server_localhost').private_key);
  });
});

describe('the directory listing', () => {
  const dirWith = (files) => {
    const d = mkdtempSync(join(TOP, 'dir-'));
    for (const [f, text] of Object.entries(files)) writeFileSync(join(d, f), text);
    return d;
  };
  test('the documented file alone passes', () => {
    assert.deepEqual(checkDirectory(dirWith({ [TLS_FILE]: '{}' })), []);
  });
  test('an extra file is refused', () => {
    assert.match(checkDirectory(dirWith({ [TLS_FILE]: '{}', 'server.pem': 'x' })).join('\n'), /must hold exactly tls\.test-key\.json; holds server\.pem, tls\.test-key\.json/);
  });
  test('an extra test key file is refused', () => {
    assert.match(checkDirectory(dirWith({ [TLS_FILE]: '{}', 'other.test-key.json': '{}' })).join('\n'), /must hold exactly/);
  });
  test('a missing file is refused', () => {
    assert.match(checkDirectory(dirWith({ 'tls.json': '{}' })).join('\n'), /must hold exactly tls\.test-key\.json; holds tls\.json/);
  });
  test('the CLI exits 1 on a root whose _tls holds an extra file', () => {
    const root = mkdtempSync(join(TOP, 'root-'));
    mkdirSync(join(root, TLS_DIR), { recursive: true });
    cpSync(join(ROOT, TLS_DIR, TLS_FILE), join(root, TLS_DIR, TLS_FILE));
    writeFileSync(join(root, TLS_DIR, 'README'), 'x');
    const r = spawnSync(process.execPath, [SCRIPT, '--root', root], { encoding: 'utf8' });
    assert.equal(r.status, 1);
    assert.match(r.stderr, /must hold exactly/);
  });
});

describe('mutants of what the envelope states', () => {
  test('an extra certificate entry', () => {
    assertReports(mutant([], (e) => e.certificates.push({ ...cert(e, 'server_localhost'), name: 'server_extra' })), /certificates: names must be exactly/);
  });
  test('a missing certificate entry', () => {
    assertReports(mutant([], (e) => e.certificates.splice(e.certificates.indexOf(cert(e, 'server_cn_only')), 1)), /certificates: names must be exactly/);
  });
  test('two entries swapped in order', () => {
    assertReports(mutant([], (e) => ([e.certificates[3], e.certificates[4]] = [e.certificates[4], e.certificates[3]])), /in that order/);
  });
  test('an extra key file', () => {
    assertReports(mutant([], (e) => e.key_files.push({ ...keyFile(e, 'client_p256_sec1'), name: 'client_extra' })), /key_files: names must be exactly/);
  });
  test('an unknown member', () => {
    assertReports(mutant(['server_localhost'], (e) => (cert(e, 'server_localhost').note = 'x')), /certificates\.server_localhost: unknown member note/);
  });
  test('an unknown top-level member', () => {
    assertReports(mutant([], (e) => (e.private_keys = [])), /envelope: unknown member private_keys/);
  });
  test('a missing private key on a leaf', () => {
    assertReports(mutant(['client_p256'], (e) => delete cert(e, 'client_p256').private_key), /client_p256: missing member private_key/);
  });
  test('the description without TEST-ONLY', () => {
    assertReports(mutant([], (e) => (e.description = e.description.replace('TEST-ONLY ', ''))), /must start with TEST-ONLY/);
  });
  test('the clock moved', () => {
    assertReports(mutant([], (e) => (e.clock = '2027-06-01T00:00:00Z')), /clock must be 2026-06-01T00:00:00Z/);
  });
  test('clock_unix one second off', () => {
    assertReports(mutant([], (e) => (e.clock_unix = 1780272001)), /clock_unix must be 1780272000/);
  });
  test('clock_unix as a string', () => {
    assertReports(mutant([], (e) => (e.clock_unix = '1780272000')), /clock_unix must be 1780272000/);
  });
  test('clock_unix missing', () => {
    assertReports(mutant([], (e) => delete e.clock_unix), /envelope: missing member clock_unix/);
  });
  test('the sentinel changed', () => {
    assertReports(mutant([], (e) => (e.sentinel_san = 'localhost')), /sentinel_san must be/);
  });
  test('a wrong SAN stated', () => {
    assertReports(mutant(['server_localhost'], (e) => (cert(e, 'server_localhost').san = ['DNS:localhost'])), /server_localhost: san is \["DNS:localhost"\], documented/);
  });
  test('a SAN stated for the CN-only leaf', () => {
    assertReports(mutant(['server_cn_only'], (e) => (cert(e, 'server_cn_only').san = ['DNS:localhost'])), /server_cn_only: san is/);
  });
  test('the expired window shifted', () => {
    assertReports(mutant(['server_expired'], (e) => (cert(e, 'server_expired').not_after = '2026-07-01T00:00:00Z')), /server_expired: window is/);
  });
  test('the not-yet-valid window shifted', () => {
    assertReports(mutant(['server_not_yet_valid'], (e) => (cert(e, 'server_not_yet_valid').not_before = '2026-01-01T00:00:00Z')), /server_not_yet_valid: window is/);
  });
  test('the good window stated as 9999-12-31', () => {
    assertReports(mutant(['server_localhost'], (e) => (cert(e, 'server_localhost').not_after = '9999-12-31T23:59:59Z')), /server_localhost: window is/);
  });
  test('the EKU swapped', () => {
    assertReports(mutant(['client_ed25519'], (e) => (cert(e, 'client_ed25519').eku = ['serverAuth'])), /client_ed25519: eku is \["serverAuth"\]/);
  });
  test('a verify result changed', () => {
    assertReports(mutant(['server_expired'], (e) => (cert(e, 'server_expired').verify[0].result = 'ok')), /server_expired: verify is/);
  });
  test('the serial changed', () => {
    assertReports(mutant(['client_p256'], (e) => (cert(e, 'client_p256').serial = '3003')), /client_p256: serial is "3003"/);
  });
  test('the issuer changed', () => {
    assertReports(mutant(['server_unrelated_ca'], (e) => (cert(e, 'server_unrelated_ca').issuer = 'server_ca')), /server_unrelated_ca: issuer is "server_ca"/);
  });
  test('the mismatched pair stated as matching', () => {
    assertReports(mutant(['client_ed25519_mismatched_key'], (e) => (cert(e, 'client_ed25519_mismatched_key').key_matches_certificate = true)), /mismatched_key: key_matches_certificate is true/);
  });
  test('a key file derived from another entry', () => {
    assertReports(mutant(['client_p256_sec1'], (e) => (keyFile(e, 'client_p256_sec1').derived_from = 'client_p384')), /client_p256_sec1: derived_from is "client_p384"/);
  });
});

describe('mutants of the PEM the envelope holds', () => {
  const swapCert = (to, from) => (e) => (cert(e, to).certificate = cert(e, from).certificate);
  test('a wrong SAN: the wrong-name certificate as server_localhost', () => {
    assertReports(mutant(['server_localhost'], swapCert('server_localhost', 'server_wrong_name')), /server_localhost: openssl reads subjectAltName DNS:wrong-name\.skyoauth\.invalid, documented DNS:localhost, IP:127\.0\.0\.1, IP:::1/);
  });
  test('the CN-only leaf with a SAN', () => {
    assertReports(mutant(['server_cn_only'], swapCert('server_cn_only', 'server_localhost')), /server_cn_only: openssl reads subjectAltName DNS:localhost, IP:127\.0\.0\.1, IP:::1, documented \(none\)/);
  });
  test('the sentinel leaf without the sentinel', () => {
    assertReports(mutant(['server_sentinel'], swapCert('server_sentinel', 'server_wrong_name')), /server_sentinel: openssl reads subjectAltName/);
  });
  test('the window shifted: an expired certificate as server_localhost', () => {
    assertReports(
      mutant(['server_localhost'], swapCert('server_localhost', 'server_expired')),
      /server_localhost: openssl reads validity 2026-01-01T00:00:00Z to 2026-02-01T00:00:00Z/,
      /server_localhost: openssl verify at 2026-06-01T00:00:00Z against server_ca \(sslserver\) gives expired, documented ok/,
    );
  });
  test('the window shifted: a good certificate as server_not_yet_valid', () => {
    assertReports(
      mutant(['server_not_yet_valid'], swapCert('server_not_yet_valid', 'server_localhost')),
      /server_not_yet_valid: openssl reads validity 2026-01-01T00:00:00Z to 2126-01-01T00:00:00Z/,
      /gives ok, documented not_yet_valid/,
    );
  });
  test('the window shifted: a good certificate as server_expired', () => {
    assertReports(mutant(['server_expired'], swapCert('server_expired', 'server_localhost')), /server_expired: openssl reads validity/, /gives ok, documented expired/);
  });
  test('the EKU swapped: a serverAuth Ed25519 certificate as client_ed25519', () => {
    assertReports(
      mutant(['client_ed25519'], swapCert('client_ed25519', 'server_localhost_ed25519')),
      /client_ed25519: openssl reads extended key usage serverAuth, documented clientAuth/,
      /client_ed25519: openssl verify at .* against client_ca \(sslclient\) gives untrusted, documented ok/,
    );
  });
  test('the wrong CA: a server_ca leaf as server_unrelated_ca', () => {
    assertReports(mutant(['server_unrelated_ca'], swapCert('server_unrelated_ca', 'server_localhost')), /against server_ca \(sslserver\) gives ok, documented untrusted/, /openssl reads issuer/);
  });
  test('the CA swapped', () => {
    assertReports(mutant(['server_ca'], swapCert('server_ca', 'client_ca')), /server_ca: openssl reads subject "CN=skyoauth TEST-ONLY client CA"/);
  });
  test('the key algorithm: client_p256 certificate and key as client_p384', () => {
    assertReports(
      mutant(['client_p384'], (e) => {
        cert(e, 'client_p384').certificate = cert(e, 'client_p256').certificate;
        cert(e, 'client_p384').private_key = cert(e, 'client_p256').private_key;
      }),
      /client_p384: openssl reads key algorithm P-256, documented P-384/,
    );
  });
  test('the key swapped: client_p256 key as client_ed25519', () => {
    assertReports(mutant(['client_ed25519'], (e) => (cert(e, 'client_ed25519').private_key = cert(e, 'client_p256').private_key)), /client_ed25519: the private key does not match the certificate, documented matching/);
  });
  test('the key swapped: the matching key in the mismatched pair', () => {
    assertReports(mutant(['client_ed25519_mismatched_key'], (e) => (cert(e, 'client_ed25519_mismatched_key').private_key = cert(e, 'client_ed25519').private_key)), /the private key matches the certificate, documented not matching/);
  });
  test('a leaf key in SEC 1 form', () => {
    assertReports(mutant(['client_p256'], (e) => (cert(e, 'client_p256').private_key = keyFile(e, 'client_p256_sec1').private_key)), /client_p256: private_key must be exactly one PKCS#8 PRIVATE KEY section/);
  });
  test('text after a certificate', () => {
    assertReports(mutant(['server_localhost'], (e) => (cert(e, 'server_localhost').certificate += 'trailing\n')), /server_localhost: certificate must be exactly one CERTIFICATE PEM section/);
  });
  test('two certificates in one entry', () => {
    assertReports(mutant(['server_localhost'], (e) => (cert(e, 'server_localhost').certificate += cert(e, 'server_ca').certificate)), /certificate must be exactly one CERTIFICATE PEM section/);
  });
  test('a CA certificate as a leaf', () => {
    assertReports(
      mutant(['server_localhost'], swapCert('server_localhost', 'server_ca')),
      /server_localhost: openssl reads serial 1001, documented 2001/,
      /server_localhost: basic constraints must be critical with CA:FALSE/,
      /server_localhost: key usage must be critical Digital Signature/,
    );
  });
  test('a version 1 certificate (no extensions)', () => {
    const v1 = forgeClient('v1-', null);
    assertReports(
      mutant(['client_ed25519'], (e) => (cert(e, 'client_ed25519').certificate = v1)),
      /client_ed25519: not an X\.509 version 3 certificate/,
      /client_ed25519: basic constraints must be critical with CA:FALSE/,
      /client_ed25519: key usage must be critical Digital Signature/,
      /client_ed25519: openssl reads extended key usage \(none\), documented clientAuth/,
    );
  });
  test('non-critical basic constraints on a leaf', () => {
    const forged = forgeClient('bc-', ['basicConstraints=CA:FALSE', 'keyUsage=critical,digitalSignature', 'extendedKeyUsage=clientAuth']);
    const errors = mutant(['client_ed25519'], (e) => (cert(e, 'client_ed25519').certificate = forged));
    assertReports(errors, /client_ed25519: basic constraints must be critical with CA:FALSE/);
    assert.ok(!errors.some((m) => /key usage must be/.test(m)), errors.join('\n'));
  });
  test('non-critical key usage on a leaf', () => {
    const forged = forgeClient('ku-', ['basicConstraints=critical,CA:FALSE', 'keyUsage=digitalSignature', 'extendedKeyUsage=clientAuth']);
    const errors = mutant(['client_ed25519'], (e) => (cert(e, 'client_ed25519').certificate = forged));
    assertReports(errors, /client_ed25519: key usage must be critical Digital Signature/);
    assert.ok(!errors.some((m) => /basic constraints must be/.test(m)), errors.join('\n'));
  });
  for (const [label, bc] of [['no path length', 'critical,CA:TRUE'], ['pathlen:1', 'critical,CA:TRUE,pathlen:1']]) {
    test(`a CA with ${label}`, () => {
      const { dir, run } = opensslIn('ca-');
      writeFileSync(join(dir, 'req.cnf'), `[req]\ndistinguished_name = dn\nprompt = no\nx509_extensions = ext\n[dn]\nCN = skyoauth TEST-ONLY server CA\n[ext]\nbasicConstraints = ${bc}\nkeyUsage = critical,keyCertSign,cRLSign\nsubjectKeyIdentifier = hash\n`);
      run('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', 'ca.key');
      run('req', '-x509', '-new', '-config', 'req.cnf', '-key', 'ca.key', '-set_serial', '0x1001', '-days', '36500', '-out', 'ca.crt');
      const ca = readFileSync(join(dir, 'ca.crt'), 'utf8');
      const errors = mutant(['server_ca'], (e) => (cert(e, 'server_ca').certificate = ca));
      assertReports(errors, /server_ca: basic constraints must be critical with CA:TRUE, pathlen:0/);
      assert.ok(!errors.some((m) => /key usage must be|openssl reads subject|openssl reads serial/.test(m)), errors.join('\n'));
    });
  }
  test('a certificate without its final line feed', () => {
    assertReports(mutant(['server_localhost'], (e) => (cert(e, 'server_localhost').certificate = cert(e, 'server_localhost').certificate.slice(0, -1))), /server_localhost: certificate must be exactly one CERTIFICATE PEM section ending in a line feed/);
  });
  test('a certificate with CRLF line ends', () => {
    assertReports(mutant(['server_localhost'], (e) => (cert(e, 'server_localhost').certificate = cert(e, 'server_localhost').certificate.replace(/\n/g, '\r\n'))), /server_localhost: certificate must be exactly one CERTIFICATE PEM section/);
  });
  test('a leaf key without its final line feed', () => {
    assertReports(mutant(['client_p256'], (e) => (cert(e, 'client_p256').private_key = cert(e, 'client_p256').private_key.slice(0, -1))), /client_p256: private_key must be exactly one PKCS#8 PRIVATE KEY section ending in a line feed/);
  });
  test('a notBefore of 2026 encoded as GeneralizedTime (RFC 5280 wants UTCTime)', () => {
    // openssl always encodes RFC 5280's way, so the mutant is made by hand:
    // the DER of server_localhost with its UTCTime notBefore rewritten as
    // the same instant in GeneralizedTime (its signature no longer holds).
    const der = Buffer.from(cert(COMMITTED, 'server_localhost').certificate.replace(/-----[A-Z ]+-----|\s/g, ''), 'base64');
    const long = (buf, off) => {
      assert.equal(buf[off], 0x30);
      assert.equal(buf[off + 1], 0x82, 'a two-byte long-form length');
      return buf.readUInt16BE(off + 2);
    };
    const tlv = (buf, off) => ({ tag: buf[off], len: buf[off + 1], next: off + 2 + buf[off + 1] });
    const certLen = long(der, 0);
    const tbsLen = long(der, 4);
    let off = 8;
    for (let i = 0; i < 4; i++) {
      assert.ok(der[off + 1] < 0x80, 'short-form lengths before the validity');
      off = tlv(der, off).next; // version, serial, signature algorithm, issuer
    }
    assert.equal(der[off], 0x30);
    const validityLen = der[off + 1];
    assert.equal(der[off + 2], 0x17, 'notBefore is a UTCTime');
    assert.equal(der.subarray(off + 4, off + 17).toString('latin1'), '260101000000Z');
    const generalized = Buffer.concat([Buffer.from([0x18, 15]), Buffer.from('20260101000000Z', 'latin1')]);
    const out = Buffer.concat([
      Buffer.from([0x30, 0x82, (certLen + 2) >> 8, (certLen + 2) & 0xff, 0x30, 0x82, (tbsLen + 2) >> 8, (tbsLen + 2) & 0xff]),
      der.subarray(8, off),
      Buffer.from([0x30, validityLen + 2]),
      generalized,
      der.subarray(off + 17),
    ]);
    const pem = `-----BEGIN CERTIFICATE-----\n${out.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
    const errors = mutant(['server_localhost'], (e) => (cert(e, 'server_localhost').certificate = pem));
    assertReports(errors, /server_localhost: validity encoded as GENERALIZEDTIME, GENERALIZEDTIME, RFC 5280 wants UTCTIME, GENERALIZEDTIME/);
    assert.ok(!errors.some((e) => /openssl reads validity/.test(e)), `the instant is unchanged:\n${errors.join('\n')}`);
  });
  test('a certificate from another generation (a look-alike client CA)', () => {
    const forged = forgeClient('lookalike-', ['basicConstraints=critical,CA:FALSE', 'keyUsage=critical,digitalSignature', 'extendedKeyUsage=clientAuth']);
    assertReports(mutant(['client_ed25519'], (e) => (cert(e, 'client_ed25519').certificate = forged)), /client_ed25519: openssl reads validity/, /client_ed25519: openssl verify at .* against client_ca \(sslclient\) gives (untrusted|openssl error \d+), documented ok/);
  });
});

describe('the signature algorithm of a P-384 issuer', () => {
  test('a leaf of the P-384 CA signed with SHA-256 is reported', () => {
    const { dir, run } = opensslIn('sha256-p384-');
    run('ecparam', '-name', 'secp384r1', '-genkey', '-noout', '-out', 'k.pem');
    run('req', '-x509', '-sha256', '-key', 'k.pem', '-subj', '/CN=x', '-days', '2', '-out', 'c.pem');
    const sha256Cert = readFileSync(join(dir, 'c.pem'), 'utf8');
    assertReports(mutant(['client_p384_ca_p256'], (e) => (cert(e, 'client_p384_ca_p256').certificate = sha256Cert)), /client_p384_ca_p256: issued by the P-384 key client_ca_p384, signed with ecdsa-with-SHA256, documented ecdsa-with-SHA384/);
  });
  test('the committed P-384 CA and its leaves are signed with SHA-384', () => {
    for (const name of ['client_ca_p384', 'client_p384_ca_ed25519', 'client_p384_ca_p256']) {
      const { dir, run } = opensslIn('sig-');
      writeFileSync(join(dir, 'c.pem'), cert(COMMITTED, name).certificate);
      assert.match(run('x509', '-in', 'c.pem', '-noout', '-text'), /Signature Algorithm: ecdsa-with-SHA384/, name);
    }
  });
});

describe('mutants of the documented set', () => {
  // A copy of the documented set with one reference broken; the check of
  // the set must name it.
  const docMutant = (mutate, pairs = CROSS_PAIRS) => {
    const set = structuredClone(EXPECTED_CERTIFICATES);
    mutate(new Map(set.map((e) => [e.name, e])), set);
    return checkDocumentedSet(set, pairs);
  };
  const leaf = (m) => m.get('client_cross_leaf');
  test('a via row naming an unknown certificate', () => {
    assertReports(docMutant((m) => (leaf(m).verify[1].via = 'client_cross_ca_by_c')), /client_cross_leaf: verify row .* names via client_cross_ca_by_c, which is no certificate entry/);
  });
  test('a via row naming a self-signed CA', () => {
    assertReports(docMutant((m) => (leaf(m).verify[1].via = 'cross_root_b')), /names via cross_root_b, which is not an intermediate/);
  });
  test('a via row naming a leaf', () => {
    assertReports(docMutant((m) => (leaf(m).verify[1].via = 'client_ed25519')), /names via client_ed25519, which is not an intermediate/);
  });
  test('a via row naming the intermediate of the other root', () => {
    assertReports(docMutant((m) => (leaf(m).verify[1].via = 'client_cross_ca')), /names via client_cross_ca, which cross_root_b did not issue \(its issuer is cross_root_a\)/);
  });
  test('a verify row naming an unknown CA', () => {
    assertReports(docMutant((m) => (m.get('client_ca2_ed25519').verify[0].ca = 'client_ca_3')), /client_ca2_ed25519: verify row .* names client_ca_3, which is not a CA entry/);
  });
  test('a verify row with an unknown member, or its members out of order', () => {
    assertReports(docMutant((m) => (leaf(m).verify[0].through = 'x')), /must have the members ca, via, purpose, result/);
    assertReports(
      docMutant((m) => {
        const { ca, via, purpose, result } = leaf(m).verify[0];
        leaf(m).verify[0] = { via, ca, purpose, result };
      }),
      /in that order/,
    );
  });
  test('a verify row missing purpose or result', () => {
    assertReports(docMutant((m) => delete leaf(m).verify[0].purpose), /must have the members ca, via, purpose, result/);
    assertReports(docMutant((m) => delete leaf(m).verify[0].result), /must have the members ca, via, purpose, result/);
  });
  test('an issuer that is not a CA entry', () => {
    assertReports(docMutant((m) => (m.get('client_cross_leaf').issuer = 'client_ed25519')), /client_cross_leaf: issuer client_ed25519 is not a CA entry/);
  });
  test('a pathlen other than 0 or 1', () => {
    assertReports(docMutant((m) => (m.get('cross_root_a').pathlen = 2)), /cross_root_a: pathlen must be 0 or 1, is 2/);
    assertReports(docMutant((m) => delete m.get('server_ca').pathlen), /server_ca: pathlen must be 0 or 1/);
  });
  test('a certified CA with no verify row against its issuer', () => {
    assertReports(docMutant((m) => (m.get('client_cross_ca').verify = [{ ca: 'cross_root_b', purpose: 'any', result: 'untrusted' }])), /client_cross_ca: a CA certified by cross_root_a must verify ok against it/);
  });
  test('a cross pair with another subject', () => {
    assertReports(docMutant((m) => (m.get('client_cross_ca_by_b').subject = 'CN=skyoauth TEST-ONLY client cross CA B')), /cross pair client_cross_ca, client_cross_ca_by_b: the subjects must be equal/);
  });
  test('a cross pair with one issuer or one serial', () => {
    assertReports(docMutant((m) => (m.get('client_cross_ca_by_b').issuer = 'cross_root_a')), /the issuers must differ/);
    assertReports(docMutant((m) => (m.get('client_cross_ca_by_b').serial = '1009')), /the serials must differ/);
  });
  test('a cross pair with another key algorithm', () => {
    assertReports(docMutant((m) => (m.get('client_cross_ca_by_b').key_algorithm = 'P-384')), /the key algorithms must be equal/);
  });
  test('a cross pair naming a leaf or no entry', () => {
    assertReports(docMutant(() => {}, [['client_cross_ca', 'client_cross_leaf']]), /cross pair client_cross_ca, client_cross_leaf: both must be CA entries/);
    assertReports(docMutant(() => {}, [['client_cross_ca', 'client_cross_ca_by_c']]), /both must be CA entries/);
  });
});

describe('mutants of the new entries', () => {
  const swapCert = (to, from) => (e) => (cert(e, to).certificate = cert(e, from).certificate);
  test('a via row changed in the envelope', () => {
    assertReports(mutant(['client_cross_leaf'], (e) => (cert(e, 'client_cross_leaf').verify[1].via = 'client_cross_ca')), /client_cross_leaf: verify is/);
  });
  test('the via row dropped from the envelope', () => {
    assertReports(mutant(['client_cross_leaf'], (e) => delete cert(e, 'client_cross_leaf').verify[1].via), /client_cross_leaf: verify is/);
  });
  test('the intermediate a via row names is missing from the envelope', () => {
    assertReports(
      mutant(['client_cross_leaf'], (e) => e.certificates.splice(e.certificates.indexOf(cert(e, 'client_cross_ca_by_b')), 1)),
      /certificates: names must be exactly/,
      /client_cross_leaf: cannot verify against cross_root_b via client_cross_ca_by_b: no such certificate/,
    );
  });
  test('the second intermediate replaced by the first: the leaf no longer verifies under cross_root_b', () => {
    assertReports(
      mutant(['client_cross_leaf'], swapCert('client_cross_ca_by_b', 'client_cross_ca')),
      /client_cross_leaf: openssl verify at .* against cross_root_b via client_cross_ca_by_b \(sslclient\) gives (untrusted|openssl error \d+), documented ok/,
    );
  });
  test('the cross leaf issued by client_ca: it verifies under client_ca and not through the intermediates', () => {
    assertReports(
      mutant(['client_cross_leaf'], swapCert('client_cross_leaf', 'client_ed25519')),
      /client_cross_leaf: openssl verify at .* against cross_root_a via client_cross_ca \(sslclient\) gives (untrusted|openssl error \d+), documented ok/,
      /client_cross_leaf: openssl verify at .* against client_ca \(sslclient\) gives ok, documented untrusted/,
    );
  });
  test('the stated key algorithm of the RSA CA', () => {
    assertReports(mutant(['client_ca_rsa'], (e) => (cert(e, 'client_ca_rsa').key_algorithm = 'P-256')), /client_ca_rsa: key_algorithm is "P-256", documented "RSA-2048"/);
  });
  test('the P-384 CA swapped for the RSA CA', () => {
    assertReports(mutant(['client_ca_p384'], swapCert('client_ca_p384', 'client_ca_rsa')), /client_ca_p384: openssl reads key algorithm RSA-2048, documented P-384/);
  });
  test('the RSA 8192 leaf swapped for the RSA 2048 one', () => {
    assertReports(
      mutant(['client_rsa8192'], (e) => {
        cert(e, 'client_rsa8192').certificate = cert(e, 'client_rsa2048').certificate;
        cert(e, 'client_rsa8192').private_key = cert(e, 'client_rsa2048').private_key;
      }),
      /client_rsa8192: openssl reads key algorithm RSA-2048, documented RSA-8192/,
    );
  });
  test('a leaf of client_ca as client_ca2_ed25519: the mismatch case does not hold', () => {
    assertReports(
      mutant(['client_ca2_ed25519'], swapCert('client_ca2_ed25519', 'client_ed25519')),
      /client_ca2_ed25519: openssl verify at .* against client_ca_2 \(sslclient\) gives untrusted, documented ok/,
      /client_ca2_ed25519: openssl verify at .* against client_ca \(sslclient\) gives ok, documented untrusted/,
    );
  });
  test('a good certificate as client_expired', () => {
    assertReports(mutant(['client_expired'], swapCert('client_expired', 'client_ed25519')), /client_expired: openssl reads validity/, /against client_ca \(sslclient\) gives ok, documented expired/);
  });
  test('client_expired verified at 2026-01-15: the time is the clock', () => {
    assertReports(checkEnvelope(copy(), { only: new Set(['client_expired']), at: '2026-01-15T00:00:00Z' }), /client_expired: openssl verify at 2026-01-15T00:00:00Z against client_ca \(sslclient\) gives ok, documented expired/);
  });
  for (const [label, bc] of [['pathlen:0', 'critical,CA:TRUE,pathlen:0'], ['no path length', 'critical,CA:TRUE']]) {
    test(`a cross root with ${label} (documented pathlen:1)`, () => {
      const forged = forgeCa(`root-${label.replace(/\W/g, '')}-`, 'skyoauth TEST-ONLY cross root A', '1007', bc);
      const errors = mutant(['cross_root_a'], (e) => (cert(e, 'cross_root_a').certificate = forged));
      assertReports(errors, /cross_root_a: basic constraints must be critical with CA:TRUE, pathlen:1/);
      assert.ok(!errors.some((m) => /key usage must be|openssl reads subject|openssl reads serial/.test(m)), errors.join('\n'));
    });
  }
  test('an intermediate with pathlen:1 (documented pathlen:0)', () => {
    // A look-alike, self-signed: the issuer checks fail too.
    const forged = forgeCa('inter-', 'skyoauth TEST-ONLY client cross CA', '1009', 'critical,CA:TRUE,pathlen:1');
    assertReports(
      mutant(['client_cross_ca'], (e) => (cert(e, 'client_cross_ca').certificate = forged)),
      /client_cross_ca: basic constraints must be critical with CA:TRUE, pathlen:0/,
      /client_cross_ca: openssl reads issuer "CN=skyoauth TEST-ONLY client cross CA", documented "CN=skyoauth TEST-ONLY cross root A" \(cross_root_a\)/,
      /client_cross_ca: openssl verify at .* against its documented issuer cross_root_a gives (untrusted|openssl error \d+), not ok/,
    );
  });
  test('an intermediate certified by the other root', () => {
    assertReports(
      mutant(['client_cross_ca'], swapCert('client_cross_ca', 'client_cross_ca_by_b')),
      /client_cross_ca: openssl reads issuer "CN=skyoauth TEST-ONLY cross root B"/,
      /client_cross_ca: openssl verify at .* against its documented issuer cross_root_a gives untrusted, not ok/,
      /cross pair client_cross_ca, client_cross_ca_by_b: openssl reads the same issuer/,
      /cross pair client_cross_ca, client_cross_ca_by_b: openssl reads the same serial 1010/,
    );
  });
  test('a cross pair with two keys', () => {
    const forged = forgeCa('pairkey-', 'skyoauth TEST-ONLY client cross CA', '1010', 'critical,CA:TRUE,pathlen:0');
    const errors = mutant(['client_cross_ca_by_b'], (e) => (cert(e, 'client_cross_ca_by_b').certificate = forged));
    assertReports(errors, /cross pair client_cross_ca, client_cross_ca_by_b: openssl reads two public keys, documented the same key/);
    assert.ok(!errors.some((m) => /the subjects|the same issuer|the same serial/.test(m)), errors.join('\n'));
  });
  test('a cross pair with two subjects', () => {
    assertReports(mutant(['client_cross_ca_by_b'], swapCert('client_cross_ca_by_b', 'client_ca_2')), /cross pair client_cross_ca, client_cross_ca_by_b: openssl reads the subjects .*, documented equal/, /openssl reads two public keys/);
  });
});

describe('mutants of the hand-made key files', () => {
  test('two sections reduced to one', () => {
    assertReports(
      mutant(['client_ed25519_two_sections'], (e) => (keyFile(e, 'client_ed25519_two_sections').private_key = cert(e, 'client_ed25519').private_key)),
      /client_ed25519_two_sections: PEM labels are PRIVATE KEY, documented PRIVATE KEY, PRIVATE KEY/,
    );
  });
  test('a second section that holds another key', () => {
    assertReports(
      mutant(['client_ed25519_two_sections'], (e) => (keyFile(e, 'client_ed25519_two_sections').private_key = cert(e, 'client_ed25519').private_key + cert(e, 'client_ed25519_mismatched_key').private_key)),
      /section 2 does not hold the private key of client_ed25519/,
    );
  });
  test('the text outside the section removed', () => {
    assertReports(mutant(['client_ed25519_text_after'], (e) => (keyFile(e, 'client_ed25519_text_after').private_key = cert(e, 'client_ed25519').private_key)), /client_ed25519_text_after: needs text after the last section/);
    assertReports(mutant(['client_ed25519_text_before'], (e) => (keyFile(e, 'client_ed25519_text_before').private_key = cert(e, 'client_ed25519').private_key)), /client_ed25519_text_before: needs text before the first section/);
  });
  test('the text on the wrong side', () => {
    assertReports(mutant(['client_ed25519_text_before'], (e) => (keyFile(e, 'client_ed25519_text_before').private_key = keyFile(e, 'client_ed25519_text_after').private_key)), /needs text before/, /has text after/);
  });
  test('the wrong label: PKCS#8 instead of SEC 1', () => {
    assertReports(mutant(['client_p256_sec1'], (e) => (keyFile(e, 'client_p256_sec1').private_key = cert(e, 'client_p256').private_key)), /client_p256_sec1: PEM labels are PRIVATE KEY, documented EC PRIVATE KEY/);
  });
  test('the key of another entry', () => {
    assertReports(mutant(['client_ed25519_text_before'], (e) => (keyFile(e, 'client_ed25519_text_before').private_key = `x\n${cert(e, 'client_ed25519_mismatched_key').private_key}`)), /section 1 does not hold the private key of client_ed25519/);
  });
  test('the wrong password of the encrypted key', () => {
    assertReports(mutant(['client_ed25519_encrypted'], (e) => (keyFile(e, 'client_ed25519_encrypted').password = 'not-the-password')), /client_ed25519_encrypted: section 1 does not hold/);
  });
  test('text between the two sections', () => {
    const ed = cert(COMMITTED, 'client_ed25519').private_key;
    assertReports(mutant(['client_ed25519_two_sections'], (e) => (keyFile(e, 'client_ed25519_two_sections').private_key = `${ed}between\n${ed}`)), /client_ed25519_two_sections: has text between sections/);
  });
  test('a key file without its final line feed', () => {
    assertReports(mutant(['client_ed25519_text_after'], (e) => (keyFile(e, 'client_ed25519_text_after').private_key = keyFile(e, 'client_ed25519_text_after').private_key.slice(0, -1))), /client_ed25519_text_after: every line must end in a line feed/);
  });
  test('text before the section on the BEGIN line', () => {
    const ed = cert(COMMITTED, 'client_ed25519').private_key;
    assertReports(mutant(['client_ed25519_text_before'], (e) => (keyFile(e, 'client_ed25519_text_before').private_key = `text ${ed}`)), /client_ed25519_text_before: every line must end in a line feed/);
  });
  test('a key file with CRLF line ends', () => {
    assertReports(mutant(['client_p256_sec1'], (e) => (keyFile(e, 'client_p256_sec1').private_key = keyFile(e, 'client_p256_sec1').private_key.replace(/\n/g, '\r\n'))), /client_p256_sec1: PEM labels are \(none\)/);
  });
  test('a password shorter than 8 characters', () => {
    const short = encryptClientKey('short-', 'aes-256-cbc', 'short');
    const errors = mutant(['client_ed25519_encrypted'], (e) => {
      keyFile(e, 'client_ed25519_encrypted').private_key = short;
      keyFile(e, 'client_ed25519_encrypted').password = 'short';
    });
    assertReports(errors, /client_ed25519_encrypted: password must be a string of at least 8 characters/);
    assert.ok(!errors.some((m) => /does not hold|not encrypted|decrypts/.test(m)), errors.join('\n'));
  });
  test('a plain key under the ENCRYPTED PRIVATE KEY label', () => {
    // openssl 3.0 reads a plain PKCS#8 key whatever the label says, with
    // any password: only the structure and a wrong password tell.
    const plain = cert(COMMITTED, 'client_ed25519').private_key.replace(/PRIVATE KEY/g, 'ENCRYPTED PRIVATE KEY');
    assertReports(
      mutant(['client_ed25519_encrypted'], (e) => (keyFile(e, 'client_ed25519_encrypted').private_key = plain)),
      /client_ed25519_encrypted: section 1 is not PBES2 with PBKDF2 and aes-256-cbc/,
      /client_ed25519_encrypted: section 1 decrypts with a wrong or empty password/,
    );
  });
  test('encrypted with another cipher', () => {
    const password = keyFile(COMMITTED, 'client_ed25519_encrypted').password;
    const other = encryptClientKey('cipher-', 'aes-128-cbc', password);
    const errors = mutant(['client_ed25519_encrypted'], (e) => (keyFile(e, 'client_ed25519_encrypted').private_key = other));
    assertReports(errors, /client_ed25519_encrypted: section 1 is not PBES2 with PBKDF2 and aes-256-cbc/);
    assert.ok(!errors.some((m) => /decrypts with a wrong|does not hold/.test(m)), errors.join('\n'));
  });
  test('the encrypted key file without its password', () => {
    assertReports(mutant(['client_ed25519_encrypted'], (e) => delete keyFile(e, 'client_ed25519_encrypted').password), /missing member password/);
  });
});

describe('the Python step of the generator', () => {
  test('a missing python3 fails with a message naming the requirement', () => {
    for (const call of [() => checkMldsaRequirement({ python: 'python3-skyoauth-absent' }), () => runMldsaStep({ issuers: {}, entries: [] }, { python: 'python3-skyoauth-absent' })]) {
      assert.throws(call, (e) => /python3-skyoauth-absent is not on PATH/.test(e.message) && /cryptography==50\.0\.1/.test(e.message) && /GENERATOR-only/.test(e.message));
    }
  });
  if (PYTHON_OPT_IN) test(`${OPT_IN} the script refuses a request that is not JSON, with a clear message`, () => {
    const r = spawnSync('python3', [MLDSA_SCRIPT], { input: 'not json', encoding: 'utf8' });
    assert.notEqual(r.status, 0);
    assert.equal(r.stdout, '');
    assert.match(r.stderr, /^gen-tls-mldsa: the request on stdin is not JSON/);
  });
  if (PYTHON_OPT_IN) test(`${OPT_IN} the script refuses an entry whose issuer it was not given`, () => {
    const entry = { name: 'x', role: 'client', cn: 'x', serial: '3015', not_before: '2026-01-01T00:00:00Z', not_after: '2126-01-01T00:00:00Z', key_algorithm: 'ML-DSA-44', issuer: 'client_ca', pathlen: null, san: null, eku: ['clientAuth'] };
    const r = spawnSync('python3', [MLDSA_SCRIPT], { input: JSON.stringify({ issuers: {}, entries: [entry] }), encoding: 'utf8' });
    assert.equal(r.status, 2);
    assert.match(r.stderr, /bad request: x: issuer 'client_ca' is neither an issuer of the request nor an earlier CA entry/);
    assert.throws(() => runMldsaStep({ issuers: {}, entries: [entry] }), /gen-tls-mldsa\.py exited 2/);
  });
  if (PYTHON_OPT_IN) test(`${OPT_IN} the script refuses an issuer whose key is not its certificate's`, () => {
    const dir = mkdtempSync(join(TOP, 'issuer-'));
    writeFileSync(join(dir, 'ca.crt'), cert(COMMITTED, 'client_ca').certificate);
    writeFileSync(join(dir, 'ca.key'), cert(COMMITTED, 'client_p256').private_key);
    const entry = { name: 'x', role: 'client', cn: 'x', serial: '3015', not_before: '2026-01-01T00:00:00Z', not_after: '2126-01-01T00:00:00Z', key_algorithm: 'ML-DSA-44', issuer: 'client_ca', pathlen: null, san: null, eku: ['clientAuth'] };
    const r = spawnSync('python3', [MLDSA_SCRIPT], { input: JSON.stringify({ issuers: { client_ca: { key: join(dir, 'ca.key'), certificate: join(dir, 'ca.crt') } }, entries: [entry] }), encoding: 'utf8' });
    assert.equal(r.status, 2);
    assert.match(r.stderr, /issuer client_ca: the key does not match the certificate/);
  });
});

// PEM of a DER buffer, 64 characters a line.
const pemOf = (label, der) => `-----BEGIN ${label}-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;

// The PEM with the one occurrence (or the last, or every one) of `from`
// in its DER replaced by `to`, of the same length.
function patchPem(pem, from, to, { which = 'one' } = {}) {
  const label = pemSections(pem)[0].label;
  const der = Buffer.from(derOfPem(pem));
  const a = Buffer.from(from);
  const b = Buffer.from(to);
  assert.equal(a.length, b.length);
  const at = [];
  for (let i = der.indexOf(a); i >= 0; i = der.indexOf(a, i + 1)) at.push(i);
  assert.ok(at.length > 0, `${a.toString('hex')} not found`);
  if (which === 'one') assert.equal(at.length, 1, `${a.toString('hex')} found ${at.length} times`);
  for (const i of which === 'last' ? at.slice(-1) : at) b.copy(der, i);
  return pemOf(label, der);
}

// DER TLV encoding, for the mutants that change a length.
const tlv = (tag, body) => {
  const n = body.length;
  const len = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : n < 0x10000 ? [0x82, n >> 8, n & 0xff] : [0x83, n >> 16, (n >> 8) & 0xff, n & 0xff];
  return Buffer.concat([Buffer.from([tag, ...len]), body]);
};

// The certificate PEM with tbsCertificate's child `index` replaced by the
// DER `child` (the signature no longer holds).
function replaceTbsChild(pem, index, child) {
  const der = derOfPem(pem);
  const [tbs, sigAlg, sig] = derChildren(der, derRead(der, 0));
  const kids = derChildren(der, tbs).map((k) => k.der);
  kids[index] = child;
  return pemOf('CERTIFICATE', tlv(0x30, Buffer.concat([tlv(0x30, Buffer.concat(kids)), sigAlg.der, sig.der])));
}

const oidBytes = (oid) => {
  const arcs = oid.split('.').map(BigInt);
  const out = [Number(arcs[0] * 40n + arcs[1])];
  for (const arc of arcs.slice(2)) {
    const chunk = [];
    let v = arc;
    do {
      chunk.unshift(Number(v & 0x7fn) | (chunk.length ? 0x80 : 0));
      v >>= 7n;
    } while (v);
    out.push(...chunk);
  }
  return tlv(0x06, Buffer.from(out));
};

describe('the ML-DSA entries: the structural check', () => {
  const STRUCTURAL = EXPECTED_CERTIFICATES.filter((e) => e.structural).map((e) => e.name);
  const setCert = (name, pem) => (e) => (cert(e, name).certificate = pem);
  const setKey = (name, pem) => (e) => (cert(e, name).private_key = pem);
  const committedCert = (name) => cert(COMMITTED, name).certificate;
  const committedKey = (name) => cert(COMMITTED, name).private_key;

  test('every ML-DSA entry passes it', () => {
    assert.deepEqual(checkEnvelope(copy(), { only: new Set(STRUCTURAL) }), []);
  });
  test('the DER reader reads what openssl 3.0 reads of their names, serial and window', () => {
    for (const name of STRUCTURAL) {
      const { dir, run } = opensslIn('read-');
      writeFileSync(join(dir, 'c.pem'), committedCert(name));
      const out = run('x509', '-in', 'c.pem', '-noout', '-subject', '-issuer', '-serial', '-startdate', '-enddate', '-dateopt', 'iso_8601', '-nameopt', 'RFC2253');
      const c = parseCertificate(derOfPem(committedCert(name)));
      const iso = (t) => t.replace('T', ' ');
      assert.equal(out, `subject=${c.subject.text}\nissuer=${c.issuer.text}\nserial=${c.serial}\nnotBefore=${iso(c.notBefore.iso)}\nnotAfter=${iso(c.notAfter.iso)}\n`, name);
    }
  });
  test('the private keys: PKCS#8 of the documented algorithm, ML-DSA in its seed form', () => {
    for (const name of STRUCTURAL.filter((n) => cert(COMMITTED, n).role !== 'ca')) {
      const k = parsePrivateKeyInfo(derOfPem(committedKey(name)));
      assert.equal(k.algorithm.oid, KEY_OIDS[cert(COMMITTED, name).key_algorithm], name);
    }
  });

  test('a wrong public key OID: ML-DSA-44 for ML-DSA-65', () => {
    const pem = patchPem(committedCert('client_mldsa65'), oidBytes(KEY_OIDS['ML-DSA-65']), oidBytes(KEY_OIDS['ML-DSA-44']));
    assertReports(
      mutant(['client_mldsa65'], setCert('client_mldsa65', pem)),
      /client_mldsa65: the DER reads key algorithm ML-DSA-44 \(2\.16\.840\.1\.101\.3\.4\.3\.17\), documented ML-DSA-65 \(2\.16\.840\.1\.101\.3\.4\.3\.18\)/,
      /client_mldsa65: the ECDSA signature does not verify against client_ca's certificate/,
    );
  });
  test('a wrong signature OID outside the TBS', () => {
    const errors = mutant(['client_ed25519_mldsa_ca'], setCert('client_ed25519_mldsa_ca', patchPem(committedCert('client_ed25519_mldsa_ca'), oidBytes(KEY_OIDS['ML-DSA-65']), oidBytes(KEY_OIDS['ML-DSA-87']), { which: 'last' })));
    assertReports(errors, /client_ed25519_mldsa_ca: the DER reads signature algorithm ML-DSA-87 .*, documented ML-DSA-65 .* \(the ML-DSA-65 key of client_ca_mldsa65\)/, /the TBS signature algorithm ML-DSA-65 .* differs from the certificate's ML-DSA-87/);
  });
  test('a wrong signature OID inside and outside the TBS', () => {
    const errors = mutant(['client_ed25519_mldsa_ca'], setCert('client_ed25519_mldsa_ca', patchPem(committedCert('client_ed25519_mldsa_ca'), oidBytes(KEY_OIDS['ML-DSA-65']), oidBytes(KEY_OIDS['ML-DSA-44']), { which: 'all' })));
    assertReports(errors, /client_ed25519_mldsa_ca: the DER reads signature algorithm ML-DSA-44/);
    assert.ok(!errors.some((m) => /differs from/.test(m)), errors.join('\n'));
  });
  test('ECDSA for an ML-DSA CA signature: client_ed25519 as client_ed25519_mldsa_ca', () => {
    assertReports(
      mutant(['client_ed25519_mldsa_ca'], setCert('client_ed25519_mldsa_ca', committedCert('client_ed25519'))),
      /client_ed25519_mldsa_ca: the DER reads signature algorithm ecdsa-with-SHA256 \(1\.2\.840\.10045\.4\.3\.2\), documented ML-DSA-65/,
      /client_ed25519_mldsa_ca: the DER reads issuer "CN=skyoauth TEST-ONLY client CA", documented "CN=skyoauth TEST-ONLY client CA ML-DSA-65" \(client_ca_mldsa65\)/,
      /client_ed25519_mldsa_ca: the private key does not match the certificate, documented matching/,
    );
  });
  test('a wrong serial', () => {
    assertReports(
      mutant(['client_mldsa65'], setCert('client_mldsa65', patchPem(committedCert('client_mldsa65'), [0x02, 0x02, 0x30, 0x16], [0x02, 0x02, 0x30, 0x17]))),
      /client_mldsa65: the DER reads serial 3017, documented 3016/,
      /client_mldsa65: the ECDSA signature does not verify/,
    );
  });
  test('a wrong pathlen on the ML-DSA CA (its ML-DSA signature is not checked: only the pathlen is reported)', () => {
    const errors = mutant(['client_ca_mldsa65'], setCert('client_ca_mldsa65', patchPem(committedCert('client_ca_mldsa65'), Buffer.from('30060101ff020100', 'hex'), Buffer.from('30060101ff020101', 'hex'))));
    assert.deepEqual(errors, ['certificates.client_ca_mldsa65: basic constraints must be critical with CA:TRUE, pathlen:0']);
  });
  test('a wrong issuer CN', () => {
    const errors = mutant(['client_ed25519_mldsa_ca'], setCert('client_ed25519_mldsa_ca', patchPem(committedCert('client_ed25519_mldsa_ca'), Buffer.from('client CA ML-DSA-65'), Buffer.from('client CA ML-DSA-66'))));
    assertReports(errors, /client_ed25519_mldsa_ca: the DER reads issuer "CN=skyoauth TEST-ONLY client CA ML-DSA-66", documented "CN=skyoauth TEST-ONLY client CA ML-DSA-65" \(client_ca_mldsa65\)/);
  });
  test('a wrong subject CN (and so the ECDSA signature)', () => {
    assertReports(
      mutant(['client_mldsa87'], setCert('client_mldsa87', patchPem(committedCert('client_mldsa87'), Buffer.from('client ML-DSA-87'), Buffer.from('client ML-DSA-88')))),
      /client_mldsa87: the DER reads subject "CN=skyoauth TEST-ONLY operator client ML-DSA-88", documented/,
      /client_mldsa87: the ECDSA signature does not verify against client_ca's certificate/,
    );
  });
  test('an authority key identifier that is not the issuer\'s', () => {
    const der = derOfPem(committedCert('client_ed25519_mldsa_ca'));
    const aki = parseCertificate(der).extensions.find((x) => x.oid === '2.5.29.35').value;
    const forged = Buffer.from(aki);
    forged[forged.length - 1] ^= 0xff;
    assertReports(mutant(['client_ed25519_mldsa_ca'], setCert('client_ed25519_mldsa_ca', patchPem(committedCert('client_ed25519_mldsa_ca'), aki, forged))), /client_ed25519_mldsa_ca: the authority key identifier must be the subject key identifier of client_ca_mldsa65's certificate alone/);
  });
  test('a server_ca leaf as a client_ca one: issuer, key identifier, EKU, SAN and signature', () => {
    assertReports(
      mutant(['client_mldsa65'], setCert('client_mldsa65', committedCert('server_localhost_mldsa65'))),
      /client_mldsa65: the DER reads issuer "CN=skyoauth TEST-ONLY server CA"/,
      /client_mldsa65: the DER reads the extensions basicConstraints, keyUsage, extendedKeyUsage, subjectAltName, subjectKeyIdentifier, authorityKeyIdentifier, documented basicConstraints, keyUsage, extendedKeyUsage, subjectKeyIdentifier, authorityKeyIdentifier/,
      /client_mldsa65: the DER reads extended key usage serverAuth, documented clientAuth/,
      /client_mldsa65: the DER reads subjectAltName DNS:localhost, IP:127\.0\.0\.1, IP:::1, documented \(none\)/,
      /client_mldsa65: the authority key identifier must be the subject key identifier of client_ca's certificate/,
      /client_mldsa65: the ECDSA signature does not verify against client_ca's certificate/,
    );
  });
  test('the server leaf without its SAN: server_localhost_mldsa65 given a client leaf of another level', () => {
    assertReports(mutant(['server_localhost_mldsa65'], setCert('server_localhost_mldsa65', committedCert('client_mldsa65'))), /server_localhost_mldsa65: the DER reads subjectAltName \(none\), documented DNS:localhost, IP:127\.0\.0\.1, IP:::1/);
  });
  test('an ML-DSA entry given a non-ML-DSA certificate and key: client_p256 as client_mldsa44', () => {
    assertReports(
      mutant(['client_mldsa44'], (e) => {
        setCert('client_mldsa44', committedCert('client_p256'))(e);
        setKey('client_mldsa44', committedKey('client_p256'))(e);
      }),
      /client_mldsa44: the DER reads key algorithm id-ecPublicKey \(1\.2\.840\.10045\.2\.1\), documented ML-DSA-44/,
      /client_mldsa44: the DER reads serial 3002, documented 3015/,
      /client_mldsa44: the DER reads private key algorithm id-ecPublicKey .*, documented ML-DSA-44/,
    );
  });
  test('the ML-DSA CA given client_ca\'s certificate', () => {
    assertReports(
      mutant(['client_ca_mldsa65'], setCert('client_ca_mldsa65', committedCert('client_ca'))),
      /client_ca_mldsa65: the DER reads serial 1002, documented 1011/,
      /client_ca_mldsa65: the DER reads key algorithm id-ecPublicKey .*, documented ML-DSA-65/,
      /client_ca_mldsa65: the DER reads signature algorithm ecdsa-with-SHA256 .*, documented ML-DSA-65/,
    );
  });
  test('an ML-DSA key of another level: ML-DSA-87 certificate and key as client_mldsa44', () => {
    assertReports(
      mutant(['client_mldsa44'], (e) => {
        setCert('client_mldsa44', committedCert('client_mldsa87'))(e);
        setKey('client_mldsa44', committedKey('client_mldsa87'))(e);
      }),
      /client_mldsa44: the DER reads key algorithm ML-DSA-87 .*, documented ML-DSA-44/,
      /client_mldsa44: the DER reads private key algorithm ML-DSA-87 .*, documented ML-DSA-44/,
    );
  });
  test('a wrong private key OID', () => {
    const pem = patchPem(committedKey('client_mldsa65'), oidBytes(KEY_OIDS['ML-DSA-65']), oidBytes(KEY_OIDS['ML-DSA-87']));
    assertReports(mutant(['client_mldsa65'], setKey('client_mldsa65', pem)), /client_mldsa65: the DER reads private key algorithm ML-DSA-87 \(2\.16\.840\.1\.101\.3\.4\.3\.19\), documented ML-DSA-65 \(2\.16\.840\.1\.101\.3\.4\.3\.18\)/);
  });
  test('an ML-DSA private key not in its seed form', () => {
    const der = derOfPem(committedKey('client_mldsa44'));
    const seed = Buffer.concat([Buffer.from([0x80, 0x20]), der.subarray(der.length - 32)]);
    const pem = patchPem(committedKey('client_mldsa44'), seed, Buffer.concat([Buffer.from([0x04, 0x20]), seed.subarray(2)]));
    assertReports(mutant(['client_mldsa44'], setKey('client_mldsa44', pem)), /client_mldsa44: the ML-DSA private key must be its 32-byte seed/);
  });
  test('an ML-DSA private key with trailing bytes', () => {
    const pem = pemOf('PRIVATE KEY', Buffer.concat([derOfPem(committedKey('client_mldsa44')), Buffer.from([0])]));
    assertReports(mutant(['client_mldsa44'], setKey('client_mldsa44', pem)), /client_mldsa44: the private key's DER does not parse as PKCS#8: 1 bytes after the key/);
  });
  test('the Ed25519 key of another entry on the ML-DSA CA\'s leaf', () => {
    assertReports(mutant(['client_ed25519_mldsa_ca'], setKey('client_ed25519_mldsa_ca', committedKey('client_ed25519'))), /client_ed25519_mldsa_ca: the private key does not match the certificate, documented matching/);
  });
  test('a notBefore of 2026 encoded as GeneralizedTime', () => {
    const pem = replaceTbsChild(committedCert('client_ca_mldsa65'), 4, tlv(0x30, Buffer.concat([tlv(0x18, Buffer.from('20260101000000Z')), tlv(0x18, Buffer.from('21260101000000Z'))])));
    const errors = mutant(['client_ca_mldsa65'], setCert('client_ca_mldsa65', pem));
    assert.deepEqual(errors, ['certificates.client_ca_mldsa65: validity encoded as GENERALIZEDTIME, GENERALIZEDTIME, RFC 5280 wants UTCTIME, GENERALIZEDTIME']);
  });
  test('a version 1 certificate', () => {
    const der = derOfPem(committedCert('client_ca_mldsa65'));
    const [tbs, sigAlg, sig] = derChildren(der, derRead(der, 0));
    const kids = derChildren(der, tbs).map((k) => k.der);
    const v1 = pemOf('CERTIFICATE', tlv(0x30, Buffer.concat([tlv(0x30, Buffer.concat(kids.slice(1, 7))), sigAlg.der, sig.der])));
    assertReports(mutant(['client_ca_mldsa65'], setCert('client_ca_mldsa65', v1)), /client_ca_mldsa65: not an X\.509 version 3 certificate/, /client_ca_mldsa65: the DER reads the extensions \(none\)/, /basic constraints must be critical/);
  });
  test('bytes after the certificate, and a truncated one', () => {
    const der = derOfPem(committedCert('client_mldsa44'));
    assertReports(mutant(['client_mldsa44'], setCert('client_mldsa44', pemOf('CERTIFICATE', Buffer.concat([der, Buffer.from([0])])))), /client_mldsa44: the certificate's DER does not parse: 1 bytes after the certificate/);
    assertReports(mutant(['client_mldsa44'], setCert('client_mldsa44', pemOf('CERTIFICATE', der.subarray(0, der.length - 1)))), /client_mldsa44: the certificate's DER does not parse: truncated/);
  });
  test('the stated key algorithm changed', () => {
    assertReports(mutant(['client_mldsa87'], (e) => (cert(e, 'client_mldsa87').key_algorithm = 'ML-DSA-65')), /client_mldsa87: key_algorithm is "ML-DSA-65", documented "ML-DSA-87"/);
  });
  test('an openssl verify row stated for an ML-DSA entry', () => {
    assertReports(mutant(['client_mldsa44'], (e) => (cert(e, 'client_mldsa44').verify = [{ ca: 'client_ca', purpose: 'sslclient', result: 'ok' }])), /client_mldsa44: verify is \[/);
  });

  // The documented set: `structural` exactly on the ML-DSA entries.
  const docMutant = (mutate) => {
    const set = structuredClone(EXPECTED_CERTIFICATES);
    mutate(new Map(set.map((e) => [e.name, e])));
    return checkDocumentedSet(set);
  };
  test('the documented set: an ML-DSA entry without structural', () => {
    assertReports(docMutant((m) => delete m.get('client_mldsa44').structural), /client_mldsa44: an ML-DSA key or issuer needs structural: true/);
    assertReports(docMutant((m) => delete m.get('client_ed25519_mldsa_ca').structural), /client_ed25519_mldsa_ca: an ML-DSA key or issuer needs structural: true/);
  });
  test('the documented set: structural on a non-ML-DSA entry', () => {
    assertReports(docMutant((m) => (m.get('client_ed25519').structural = true)), /client_ed25519: structural is only for an ML-DSA key or issuer/);
  });
  test('the documented set: verify rows on a structural entry, none on another', () => {
    assertReports(docMutant((m) => (m.get('client_mldsa65').verify = [{ ca: 'client_ca', purpose: 'sslclient', result: 'ok' }])), /client_mldsa65: a structural entry has no verify rows/);
    assertReports(docMutant((m) => (m.get('client_p256').verify = [])), /client_p256: needs at least one verify row/);
  });
  test('the documented set: a verify row against the ML-DSA CA', () => {
    assertReports(docMutant((m) => m.get('client_ed25519').verify.push({ ca: 'client_ca_mldsa65', purpose: 'sslclient', result: 'untrusted' })), /client_ed25519: verify row .* names a structural \(ML-DSA\) CA/);
  });
  test('the documented set: a structural leaf documented as not matching its key', () => {
    assertReports(docMutant((m) => (m.get('client_mldsa87').key_matches_certificate = false)), /client_mldsa87: a structural leaf's key matches its certificate/);
  });
});

describe('helpers', () => {
  test('canonicalIp', () => {
    assert.equal(canonicalIp('0:0:0:0:0:0:0:1'), '::1');
    assert.equal(canonicalIp('::1'), '::1');
    assert.equal(canonicalIp('2001:DB8:0:0:1:0:0:1'), '2001:db8::1:0:0:1');
    assert.equal(canonicalIp('2001:db8:0:1:1:1:1:1'), '2001:db8:0:1:1:1:1:1');
    assert.equal(canonicalIp('127.0.0.1'), '127.0.0.1');
  });
  test('the DER reader', () => {
    assert.equal(oidOf(derRead(Buffer.from('060960864801650304031 2'.replace(/ /g,''), 'hex'))), '2.16.840.1.101.3.4.3.18');
    assert.equal(oidOf(derRead(Buffer.from('06032b6570', 'hex'))), '1.3.101.112');
    assert.equal(oidOf(derRead(Buffer.from('06082a8648ce3d040302', 'hex'))), '1.2.840.10045.4.3.2');
    assert.throws(() => derRead(Buffer.from('048101aa', 'hex')), /non-minimal length/);
    assert.throws(() => derRead(Buffer.from('0403aa', 'hex')), /truncated/);
    assert.deepEqual(derChildren(Buffer.from('3006020101020102', 'hex'), derRead(Buffer.from('3006020101020102', 'hex'))).map((n) => n.body[0]), [1, 2]);
  });
  test('pemSections', () => {
    const one = '-----BEGIN A-----\nQQ==\n-----END A-----\n';
    assert.deepEqual(pemSections(`x\n${one}${one}`).map((s) => [s.label, s.start]), [['A', 2], ['A', 2 + one.length]]);
    assert.deepEqual(pemSections('-----BEGIN A-----\nQQ==\n-----END B-----\n'), []);
  });
});

describe('the verification time', () => {
  // Removing -attime would verify at the wall clock, which gives the
  // documented results too until 2125: only a moved clock tells them apart.
  test('is the clock: at 2026-01-15 the expired leaf verifies', () => {
    assertReports(checkEnvelope(copy(), { only: new Set(['server_expired']), at: '2026-01-15T00:00:00Z' }), /server_expired: openssl verify at 2026-01-15T00:00:00Z against server_ca \(sslserver\) gives ok, documented expired/);
  });
  test('is the clock: at 2125-06-01 the not-yet-valid leaf verifies', () => {
    assertReports(checkEnvelope(copy(), { only: new Set(['server_not_yet_valid']), at: '2125-06-01T00:00:00Z' }), /server_not_yet_valid: openssl verify at 2125-06-01T00:00:00Z .* gives ok, documented not_yet_valid/);
  });
});
