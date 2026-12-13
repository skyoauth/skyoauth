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

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createPrivateKey } from 'node:crypto';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { CLOCK, CROSS_PAIRS, EXPECTED_CERTIFICATES, EXPECTED_KEY_FILES, SENTINEL_SAN, TLS_DIR, TLS_FILE, canonicalIp, checkDirectory, checkDocumentedSet, checkEnvelope, checkRoot, opensslVersion, pemSections } from './check-tls-fixtures.mjs';
import { generate } from './gen-tls-fixtures.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..', '..');
const SCRIPT = join(HERE, 'check-tls-fixtures.mjs');
const COMMITTED = JSON.parse(readFileSync(join(ROOT, TLS_DIR, TLS_FILE), 'utf8'));
const TOP = mkdtempSync(join(tmpdir(), 'check-tls-fixtures-test-'));
after(() => rmSync(TOP, { recursive: true, force: true }));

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
    assert.match(r.stdout, /35 certificates and 6 key files hold their documented properties/);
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
      ],
    );
    assert.deepEqual(
      EXPECTED_CERTIFICATES.map((c) => `${c.name} ${c.serial}`).filter((x) => /^(client_ca_2|client_ca_rsa|client_ca_p384|cross_root_|client_cross_ca|client_expired|client_unrelated_ca|client_ca2_|client_rsa_ca_|client_p384_ca_|client_cross_leaf|client_rsa8192|server_localhost_rsa8192)/.test(x)),
      ['client_ca_2 1004', 'client_ca_rsa 1005', 'client_ca_p384 1006', 'cross_root_a 1007', 'cross_root_b 1008', 'client_cross_ca 1009', 'client_cross_ca_by_b 1010', 'client_expired 3006', 'client_unrelated_ca 3007', 'client_ca2_ed25519 3008', 'client_rsa_ca_ed25519 3009', 'client_rsa_ca_p256 3010', 'client_p384_ca_ed25519 3011', 'client_p384_ca_p256 3012', 'client_cross_leaf 3013', 'client_rsa8192 3014', 'server_localhost_rsa8192 2010'],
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
      ],
    );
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

describe('a fresh generation', () => {
  const fresh = generate();
  test('holds every documented property', () => {
    assert.deepEqual(checkEnvelope(fresh), []);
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

describe('helpers', () => {
  test('canonicalIp', () => {
    assert.equal(canonicalIp('0:0:0:0:0:0:0:1'), '::1');
    assert.equal(canonicalIp('::1'), '::1');
    assert.equal(canonicalIp('2001:DB8:0:0:1:0:0:1'), '2001:db8::1:0:0:1');
    assert.equal(canonicalIp('2001:db8:0:1:1:1:1:1'), '2001:db8:0:1:1:1:1:1');
    assert.equal(canonicalIp('127.0.0.1'), '127.0.0.1');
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
