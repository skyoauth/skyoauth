// Self-test of transcript.mjs (pure: no browser, no ffmpeg, no network):
//   node --test scripts/demo/transcript.test.mjs
//
// Each rejection is shown with a mutant of a valid transcript: the valid
// one passes, the mutant fails with the expected message on the expected
// line.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { BEARER_AUTH_PARAMS, JsonObject, MAX_COLUMNS, MAX_RECORD_BYTES, SECRET_RULES, UNIX_MAX_S, hasBearerCredential, hasLongBase64url, hasUnixTime, jsonErrorOffset, main, mergeSecrets, printableName, readTranscript, recordsFromBytes, scanJson, secretsFromFile, secretVariants, validateTranscript } from './transcript.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const SCRIPT = join(HERE, 'transcript.mjs');
const SAMPLE = join(HERE, 'sample', 'sample.transcript.jsonl');
const TMP = mkdtempSync(join(tmpdir(), 'demo-transcript-test-'));
after(() => rmSync(TMP, { recursive: true, force: true }));
const KEY_FILE = join(HERE, '..', '..', 'tests', 'conformance', 'fixtures', '_recovery', 'recovery.test-key.json');

const rec = (step, type, text) => JSON.stringify({ step, type, text });
const BASE = [
  rec(0, 'caption', 'A valid caption'),
  rec(1, 'command', 'example-operator status'),
  rec(2, 'output', 'line one\nline two'),
  rec(3, 'note', 'library call: example::read()'),
];
const file = (lines) => Buffer.from(lines.map((l) => `${l}\n`).join(''), 'utf8');
const check = (bytes, options) => validateTranscript(typeof bytes === 'string' ? Buffer.from(bytes, 'utf8') : bytes, options);

// Replaces record `index` of BASE (0-based) and expects exactly the errors
// matching `pattern`, on that record's line.
function rejects(replacement, pattern, index = 2) {
  const lines = [...BASE];
  lines[index] = replacement;
  const { errors } = check(file(lines));
  assert.ok(errors.length > 0, `accepted: ${replacement}`);
  assert.ok(
    errors.some((e) => e.line === index + 1 && pattern.test(e.message)),
    `expected ${pattern} on line ${index + 1}, got ${JSON.stringify(errors)}`,
  );
}

function accepts(replacement, index = 2) {
  const lines = [...BASE];
  lines[index] = replacement;
  const { errors, records } = check(file(lines));
  assert.deepEqual(errors, [], `rejected: ${replacement}`);
  assert.equal(records.length, BASE.length);
}

describe('valid transcripts', () => {
  it('accepts the base transcript and returns its records', () => {
    const { errors, records } = check(file(BASE));
    assert.deepEqual(errors, []);
    assert.deepEqual(records[2], { step: 2, type: 'output', text: 'line one\nline two' });
  });

  it('accepts the committed sample, which is marked as a sample in a caption', () => {
    const { errors, records } = check(readFileSync(SAMPLE));
    assert.deepEqual(errors, []);
    assert.ok(records.some((r) => r.type === 'caption' && /\bSAMPLE\b/.test(r.text)));
  });
});

describe('structure', () => {
  it('rejects unknown fields, wall-clock fields included', () => {
    for (const extra of ['ts', 'time', 'timestamp', 'elapsed_ms', 'id']) {
      rejects(JSON.stringify({ step: 2, type: 'output', text: 'x', [extra]: 1 }), /^1 unknown field\(s\) \(allowed: step, type, text, allow\)$/);
    }
  });

  it('rejects missing fields', () => {
    rejects(JSON.stringify({ step: 2, type: 'output' }), /missing field "text"/);
    rejects(JSON.stringify({ step: 2, text: 'x' }), /missing field "type"/);
    rejects(JSON.stringify({ type: 'output', text: 'x' }), /missing field "step"/);
  });

  it('rejects unknown types', () => {
    rejects(rec(2, 'stdout', 'x'), /^"type" must be one of caption, command, output, note, chapter$/);
    rejects(rec(2, 'Caption', 'x'), /^"type" must be one of/);
    rejects(JSON.stringify({ step: 2, type: 1, text: 'x' }), /^"type" must be one of/);
  });

  it('rejects a step that does not count from 0 with no gap', () => {
    rejects(rec(1, 'caption', 'x'), /^"step" must be 0 \(steps count from 0 with no gap\)$/, 0);
    rejects(rec(3, 'output', 'x'), /^"step" must be 2 /);
    rejects(rec(1, 'output', 'x'), /^"step" must be 2 /);
    rejects(JSON.stringify({ step: '2', type: 'output', text: 'x' }), /non-negative integer/);
    rejects(JSON.stringify({ step: 2.5, type: 'output', text: 'x' }), /non-negative integer/);
    rejects(JSON.stringify({ step: -1, type: 'output', text: 'x' }), /non-negative integer/);
  });

  it('rejects non-object records, non-JSON and empty or non-string text', () => {
    rejects('[2,"output","x"]', /must be a JSON object/);
    rejects('null', /must be a JSON object/);
    rejects('{"step":2,', /^not JSON at character 11$/);
    rejects('not json', /^not JSON at character 1$/);
    rejects(rec(2, 'output', ''), /"text" is empty/);
    rejects(JSON.stringify({ step: 2, type: 'output', text: 5 }), /"text" must be a string/);
  });

  it('rejects a record that is not in canonical form (spaces, key order, duplicate keys, escapes)', () => {
    rejects('{"step": 2, "type": "output", "text": "x"}', /canonical form/);
    rejects('{"type":"output","step":2,"text":"x"}', /canonical form/);
    rejects('{"step":2,"type":"output","text":"hidden","text":"x"}', /canonical form/);
    rejects('{"step":2,"type":"output","text":"\\u0078"}', /canonical form/);
  });

  it('rejects an empty file, a blank line, a missing final LF, a BOM and invalid UTF-8', () => {
    assert.match(check('').errors[0].message, /empty transcript/);
    const blank = check(`${BASE[0]}\n\n${BASE[1]}\n`).errors;
    assert.ok(blank.some((e) => e.line === 2 && /blank line/.test(e.message)), JSON.stringify(blank));
    const nolf = check(file(BASE).subarray(0, -1)).errors;
    assert.deepEqual(nolf, [{ line: 4, message: 'missing final line feed' }]);
    assert.ok(check(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), file(BASE)])).errors.some((e) => /byte order mark/.test(e.message)));
    assert.match(check(Buffer.concat([file(BASE), Buffer.from([0xff, 0x0a])])).errors[0].message, /not valid UTF-8/);
  });
});

describe('characters and lengths', () => {
  it('rejects CR line endings and CR in text', () => {
    const crlf = check(BASE.map((l) => `${l}\r\n`).join('')).errors;
    assert.ok(crlf.length >= BASE.length && crlf.every((e) => /carriage return/.test(e.message)), JSON.stringify(crlf));
    rejects(rec(2, 'output', 'progress 10%\rprogress 20%'), /control or bidirectional character U\+000D/);
  });

  it('rejects control characters, ANSI escapes, tabs, DEL, C1 and bidirectional overrides', () => {
    for (const [ch, code] of [
      ['\u0000', '0000'],
      ['\u0007', '0007'],
      ['\t', '0009'],
      ['\u001b[31m', '001B'],
      ['\u007f', '007F'],
      ['\u0085', '0085'],
      ['\u202e', '202E'],
      ['\u2066', '2066'],
    ]) {
      rejects(rec(2, 'output', `a${ch}b`), new RegExp(`U\\+${code}`));
    }
  });

  it('allows LF only in output and note', () => {
    accepts(rec(2, 'output', 'a\nb'));
    accepts(rec(3, 'note', 'a\nb'), 3);
    rejects(rec(0, 'caption', 'a\nb'), /a caption is one line/, 0);
    rejects(rec(1, 'command', 'a\nb'), /a command is one line/, 1);
  });

  it(`caps every displayed line at ${MAX_COLUMNS} characters (code points)`, () => {
    accepts(rec(2, 'output', 'x'.repeat(MAX_COLUMNS)));
    accepts(rec(2, 'output', 'é'.repeat(MAX_COLUMNS)));
    rejects(rec(2, 'output', 'x'.repeat(MAX_COLUMNS + 1)), /line 1 is 121 characters/);
    rejects(rec(2, 'output', `ok\n${'x'.repeat(MAX_COLUMNS + 1)}`), /line 2 is 121 characters/);
  });

  it(`caps a record at ${MAX_RECORD_BYTES} bytes`, () => {
    const big = Array.from({ length: 200 }, () => 'y'.repeat(100)).join('\n');
    rejects(rec(2, 'output', big), new RegExp(`longer than ${MAX_RECORD_BYTES} bytes`));
  });
});

describe('secrets and wall-clock values', () => {
  it('rejects PEM blocks of any kind', () => {
    for (const label of ['PRIVATE KEY', 'EC PRIVATE KEY', 'OPENSSH PRIVATE KEY', 'CERTIFICATE', 'PUBLIC KEY']) {
      rejects(rec(2, 'output', `-----BEGIN ${label}-----\nMC4CAQAwBQYDK2VwBCIEIA\n-----END ${label}-----`), /PEM block/);
    }
  });

  it('rejects JWT-shaped strings (JWS, unsecured JWT, JWE), alone or inside other text', () => {
    const jws = 'eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl';
    rejects(rec(2, 'output', jws), /JWT-shaped/);
    rejects(rec(2, 'output', `token=${jws};`), /JWT-shaped/);
    rejects(rec(2, 'output', 'eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.'), /JWT-shaped/);
    rejects(rec(2, 'output', 'eyJhbGciOiJSU0EtT0FFUCJ9.a2V5.aXY.Y2lwaGVy.dGFn'), /JWT-shaped/);
    accepts(rec(2, 'output', 'token: <redacted> (type JWT, audience sample-api)'));
  });

  it('rejects Bearer credentials and allows prose and redacted values', () => {
    for (const text of [
      'Authorization: Bearer abc123',
      'authorization: bearer mF_9.B5f-4.1JqM',
      'BEARER dGhpcyBpcyBhIHRva2Vu==',
      'Bearer abcdefghijklmnopqrstuvwxyz',
      'Bearer a/b+c',
    ]) {
      rejects(rec(2, 'output', text), /Bearer credential/);
    }
    for (const text of ['Authorization: Bearer <redacted>', 'Bearer tokens are shown as their type.', 'a Bearer token-bound flow']) {
      accepts(rec(2, 'output', text));
    }
    assert.equal(hasBearerCredential('Bearer authentication'), false);
    assert.equal(hasBearerCredential('Bearer authentication1'), true);
  });

  it('rejects timestamp-like values and allows a bare date', () => {
    for (const [text, what] of [
      ['created_at: 2026-11-27T10:15:00Z', /date and time/],
      ['2026-11-27 10:15', /date and time/],
      ['Date: Fri, 27 Nov 2026 10:15:00 GMT', /HTTP date/],
      ['at 10:15:00', /time of day/],
      ['iat: 1795694100', /Unix time/],
      ['exp=1795694100000', /Unix time/],
    ]) {
      rejects(rec(2, 'output', text), what);
    }
    accepts(rec(2, 'output', 'ruled on 2026-11-27, revision 3, port 8443'));
    accepts(rec(2, 'output', 'id 0123456789 and v1.795694100'));
  });

  it('bounds Unix times numerically: 10-digit seconds and 13-digit milliseconds from 2001 to 2286', () => {
    for (const text of ['1000000000', '2051222400', '2051222400000', '4102444800', `${UNIX_MAX_S}`, '9999999999999', 'at 1795694100.']) {
      assert.equal(hasUnixTime(text), true, text);
    }
    rejects(rec(2, 'output', 'exp: 2051222400'), /Unix time/);
    rejects(rec(2, 'output', 'exp_ms: 2051222400000'), /Unix time/);
    for (const text of ['0999999999', '999999999', '12345678901', '123456789012', '0123456789012', 'v2051222400', '2051222400.5', '1.2051222400']) {
      assert.equal(hasUnixTime(text), false, text);
    }
  });

  it('rejects the value of a --secret-env variable, also in its JSON-escaped form', () => {
    const secrets = new Map([['DEMO_SECRET', 'not-a-real-secret-42']]);
    const lines = [...BASE];
    lines[1] = rec(1, 'command', 'login --password not-a-real-secret-42');
    const { errors } = check(file(lines), { secrets });
    assert.deepEqual(errors, [{ line: 2, message: 'the value of DEMO_SECRET appears in the record' }]);
    const quoted = new Map([['Q', 'quote"and\\slash']]);
    lines[1] = rec(1, 'command', 'echo quote"and\\slash');
    assert.equal(check(file(lines), { secrets: quoted }).errors.length, 1);
    assert.deepEqual(check(file(BASE), { secrets }).errors, []);
  });

  it('reports every bad record with its own line number', () => {
    const lines = [...BASE, rec(4, 'output', 'Bearer abc123'), rec(5, 'output', 'fine'), rec(6, 'output', 'at 10:15:00')];
    const { errors } = check(file(lines));
    assert.deepEqual(
      errors.map((e) => e.line),
      [5, 7],
    );
  });
});

describe('Authorization fields', () => {
  it('require exactly <redacted> as the Bearer value, with no heuristic', () => {
    for (const text of [
      'Authorization: Bearer tokens',
      'authorization: bearer abc',
      'AUTHORIZATION:Bearer x',
      'Proxy-Authorization: Bearer someword',
      'Authorization: Bearer',
      'Authorization: Bearer $TOKEN',
      'curl -H "Authorization: Bearer ${TOKEN}"',
      '{"authorization": "Bearer abc"}',
      "authorization='Bearer abc'",
      'Authorization: Bearer redacted',
      'Authorization: Bearer <REDACTED>',
    ]) {
      assert.equal(hasBearerCredential(text), true, text);
      rejects(rec(2, 'output', text), /^Bearer credential in "text"$/);
    }
    for (const text of ['Authorization: Bearer <redacted>', 'curl -H "Authorization: Bearer <redacted>"', '{"authorization": "Bearer <redacted>"}']) {
      accepts(rec(2, 'output', text));
    }
  });

  it('apply to JSON-escaped keys and values too ({\\"Authorization\\": \\"Bearer x\\"})', () => {
    // Values the general Bearer rule alone would let through (no digit,
    // shorter than 16): only the field rule refuses them.
    for (const text of [
      '{\\"Authorization\\": \\"Bearer abc\\"}',
      '{\\"proxy-authorization\\":\\"Bearer someword\\"}',
      'body: "{\\"authorization\\": \\"Bearer <redacted>x\\"}"',
      '{\\"Authorization\\": \\"Bearer \\"}',
    ]) {
      assert.equal(hasBearerCredential(text), true, text);
      rejects(rec(2, 'output', text), /^Bearer credential in "text"$/);
    }
    for (const text of ['{\\"Authorization\\": \\"Bearer <redacted>\\"}', 'body: "{\\"proxy-authorization\\":\\"Bearer <redacted>\\"}"']) {
      assert.equal(hasBearerCredential(text), false, text);
      accepts(rec(2, 'output', text));
    }
  });

  it('hold a single record to exactly <redacted>, and accept only a joined form that starts with it', () => {
    for (const text of ['Authorization: Bearer <redacted>abc123', 'Authorization: Bearer <redacted>x', 'Proxy-Authorization: Bearer <redacted>)', '{"authorization": "Bearer <redacted>tok"}']) {
      assert.equal(hasBearerCredential(text), true, text);
      rejects(rec(2, 'output', text), /^Bearer credential in "text"$/);
    }
    // In a joined form the next line or record is glued to the value.
    assert.equal(hasBearerCredential('Authorization: Bearer <redacted>next', { joined: true }), false);
    assert.equal(hasBearerCredential('Authorization: Bearer abc', { joined: true }), true);
    accepts(rec(2, 'output', 'Authorization: Bearer <redacted>\nnext line'));
    assert.deepEqual(errorsOf(transcript(['command', 'curl -H "Authorization: Bearer <redacted>'], ['output', 'ok'])), []);
    assert.deepEqual(errorsOf(transcript(['output', 'Authorization: Bearer <redacted>'], ['output', 'ok'], ['note', 'n'])), []);
  });

  it('leave WWW-Authenticate challenges and prose to the general rule', () => {
    accepts(rec(2, 'output', 'WWW-Authenticate: Bearer realm="skyoauth"'));
    accepts(rec(2, 'output', 'the Authorization header carries Bearer tokens'));
  });
});

describe('Bearer auth-params', () => {
  it('passes a WWW-Authenticate challenge and its error parameters', () => {
    for (const text of [
      'WWW-Authenticate: Bearer realm="skyoauth"',
      'Bearer error="invalid_token"',
      'WWW-Authenticate: Bearer realm="skyoauth", error="invalid_token", error_description="expired"',
      'Bearer realm = "skyoauth"',
      'Bearer scope=read',
    ]) {
      accepts(rec(2, 'output', text));
      assert.equal(hasBearerCredential(text), false, text);
    }
  });

  it('still refuses tokens, padded tokens included', () => {
    for (const text of ['Bearer abc123', 'Bearer abc123==', 'Bearer abc123= x', 'Bearer abc123=,', 'Authorization: Bearer mF_9.B5f-4.1JqM realm="x"']) {
      assert.equal(hasBearerCredential(text), true, text);
    }
  });

  it('takes name= as an auth-param only for the known Bearer parameter names', () => {
    assert.deepEqual(BEARER_AUTH_PARAMS, ['realm', 'scope', 'error', 'error_description', 'error_uri', 'resource_metadata']);
    for (const text of [
      '{"token_type": "Bearer dGhpc2lzYXNlY3JldHRva2VuMTI="}',
      'curl -H "X-Upstream-Auth: Bearer abc123def456ghi7="',
      'Bearer a1b2c3d4=e5f6',
      'Bearer token="abc"',
      'Bearer access_token=abc',
    ]) {
      assert.equal(hasBearerCredential(text), true, text);
      rejects(rec(2, 'output', text), /^Bearer credential in "text"$/);
    }
    for (const name of BEARER_AUTH_PARAMS) {
      for (const text of [`WWW-Authenticate: Bearer ${name}="v"`, `Bearer ${name.toUpperCase()}=v`, `"Bearer ${name}=\\"v\\""`]) {
        assert.equal(hasBearerCredential(text), false, text);
      }
      accepts(rec(2, 'output', `WWW-Authenticate: Bearer ${name}="value"`));
    }
  });
});

const JWT = 'eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl';
const SIG_HEX = createHash('sha512').update('demo signature').digest('hex');
const SIG_B64URL = createHash('sha512').update('demo signature').digest('base64url');
const PUB_HEX = createHash('sha256').update('demo public key').digest('hex');
const KEYS = JSON.parse(readFileSync(KEY_FILE, 'utf8')).keys;

// A transcript of the given [type, text] records (and allow markers).
const transcript = (...records) => file(records.map(([type, text, allow], step) => (allow ? JSON.stringify({ step, type, text, allow }) : rec(step, type, text))));
const errorsOf = (bytes, options) => check(bytes, options).errors;

describe('secret rules across line breaks and records', () => {
  it('finds a JWT wrapped over lines of one record', () => {
    const errors = errorsOf(transcript(['caption', 'c'], ['output', `token:\n${JWT.slice(0, 20)}\n${JWT.slice(20)}`]));
    assert.deepEqual(errors, [{ line: 2, message: 'JWT-shaped string in "text" with its line breaks removed' }]);
  });

  it('finds a JWT split over two adjacent records, reported on the last line', () => {
    const errors = errorsOf(transcript(['caption', 'c'], ['output', JWT.slice(0, 30)], ['output', JWT.slice(30)], ['note', 'n']));
    assert.deepEqual(errors, [{ line: 3, message: 'JWT-shaped string across the records on lines 2-3 (texts joined)' }]);
  });

  it('finds a JWT split over three output and note records (no pair holds it)', () => {
    const [a, b, c] = JWT.split('.');
    const errors = errorsOf(transcript(['command', 'x'], ['output', a], ['note', `.${b}`], ['output', `.${c}`]));
    assert.deepEqual(errors, [{ line: 4, message: 'JWT-shaped string across the records on lines 2-4 (texts joined)' }]);
  });

  it('finds a JWT split over adjacent records of other types', () => {
    const errors = errorsOf(transcript(['command', `curl -H x:${JWT.slice(0, 25)}`], ['caption', JWT.slice(25)]));
    assert.equal(errors.length, 1);
    assert.match(errors[0].message, /^JWT-shaped string across the records on lines 1-2/);
  });

  it('finds Bearer and its token on separate lines, or in separate records', () => {
    assert.deepEqual(errorsOf(transcript(['output', 'token type: Bearer\nabc123def456'])), [
      { line: 1, message: 'Bearer credential in "text" with its line breaks removed' },
    ]);
    assert.deepEqual(errorsOf(transcript(['command', 'echo Bearer'], ['output', 'abc123def456'])), [
      { line: 2, message: 'Bearer credential across the records on lines 1-2 (texts joined)' },
    ]);
  });

  it('finds a PEM header wrapped over lines', () => {
    assert.match(errorsOf(transcript(['output', '-----BEGIN PRIV\nATE KEY-----']))[0].message, /^PEM block in "text" with its line breaks removed/);
  });

  it('finds a --secret-env value wrapped over lines or split over records', () => {
    const secrets = new Map([['DEMO_SECRET', 'not-a-real-secret-42']]);
    assert.deepEqual(errorsOf(transcript(['output', 'pw: not-a-real-\nsecret-42']), { secrets }), [
      { line: 1, message: 'the value of DEMO_SECRET in "text" with its line breaks removed' },
    ]);
    assert.deepEqual(errorsOf(transcript(['output', 'pw: not-a-real'], ['output', '-secret-42']), { secrets }), [
      { line: 2, message: 'the value of DEMO_SECRET across the records on lines 1-2 (texts joined)' },
    ]);
  });

  it('reports a value found in one record once, not again for the windows that hold it', () => {
    const errors = errorsOf(transcript(['output', 'a'], ['output', JWT], ['output', 'b'], ['output', 'c']));
    assert.deepEqual(errors, [{ line: 2, message: 'JWT-shaped string in "text"' }]);
  });

  it('applies the timestamp rules per line only', () => {
    accepts(rec(2, 'output', 'ends 10:15\n:00 later'));
    accepts(rec(2, 'output', '2026-11-27\n10:15'));
  });
});

describe('signature-sized runs', () => {
  it('refuses 96 or more hex digits and allows 95 and a 64-digit public key', () => {
    rejects(rec(2, 'output', `sig: ${SIG_HEX}`), /^hex run of 96 or more digits \(signature-sized\) in "text"$/);
    rejects(rec(2, 'output', 'a'.repeat(96)), /hex run of 96/);
    accepts(rec(2, 'output', 'a'.repeat(95)));
    accepts(rec(2, 'output', `public_key: ${PUB_HEX}`));
  });

  it('refuses a signature wrapped over lines or split over records', () => {
    rejects(rec(2, 'output', `${SIG_HEX.slice(0, 64)}\n${SIG_HEX.slice(64)}`), /^hex run of 96 .* with its line breaks removed$/);
    const errors = errorsOf(transcript(['output', SIG_HEX.slice(0, 50)], ['output', SIG_HEX.slice(50)]));
    assert.match(errors[0].message, /^hex run of 96 .* across the records on lines 1-2/);
  });

  it('allows labelled public keys on adjacent lines (the labels break the run)', () => {
    accepts(rec(2, 'output', KEYS.map((k) => `public_key: ${k.public_key}`).join('\n')));
  });

  it('refuses 86 or more base64url characters with upper, lower and digit', () => {
    assert.equal(SIG_B64URL.length, 86);
    assert.ok(hasLongBase64url(SIG_B64URL));
    rejects(rec(2, 'output', `sig=${SIG_B64URL}`), /^base64url run of 86 or more characters \(signature-sized\) in "text"$/);
    // Alone: next to another record's text, the direct join would extend the run.
    assert.deepEqual(errorsOf(transcript(['output', SIG_B64URL.slice(0, 85)])), []);
    accepts(rec(2, 'output', '-'.repeat(100)));
    accepts(rec(2, 'output', 'abc1-'.repeat(20)));
    const errors = errorsOf(transcript(['output', SIG_B64URL.slice(0, 43)], ['output', SIG_B64URL.slice(43)]));
    assert.match(errors[0].message, /^base64url run of 86 .* across the records on lines 1-2/);
  });
});

describe('allow marker "hex-across-lines"', () => {
  const twoKeys = `${PUB_HEX}\n${createHash('sha256').update('second key').digest('hex')}`;

  it('lifts only the joined-form hex rule: two bare public keys on adjacent lines', () => {
    assert.match(errorsOf(transcript(['output', twoKeys]))[0].message, /^hex run of 96 .* with its line breaks removed/);
    assert.deepEqual(errorsOf(transcript(['output', twoKeys, 'hex-across-lines'])), []);
    const { records } = check(transcript(['output', twoKeys, 'hex-across-lines']));
    assert.equal(records[0].allow, 'hex-across-lines');
  });

  it('also lifts it for the windows that hold the marked record', () => {
    assert.deepEqual(errorsOf(transcript(['output', PUB_HEX, 'hex-across-lines'], ['output', PUB_HEX])), []);
    assert.match(errorsOf(transcript(['output', PUB_HEX], ['output', PUB_HEX]))[0].message, /across the records on lines 1-2/);
  });

  it('still checks a stretch of three or more unmarked records beside a marked one', () => {
    const parts = [SIG_HEX.slice(0, 43), SIG_HEX.slice(43, 86), SIG_HEX.slice(86)];
    // No pair of the parts reaches 96 digits; the three together do.
    assert.ok(parts[0].length + parts[1].length < 96 && parts[1].length + parts[2].length < 96);
    const split = parts.map((p) => ['output', p]);
    const marked = ['output', PUB_HEX, 'hex-across-lines'];
    assert.deepEqual(errorsOf(transcript(marked, ...split)), [{ line: 4, message: 'hex run of 96 or more digits (signature-sized) across the records on lines 2-4 (texts joined)' }]);
    assert.deepEqual(errorsOf(transcript(...split, marked)), [{ line: 3, message: 'hex run of 96 or more digits (signature-sized) across the records on lines 1-3 (texts joined)' }]);
    assert.deepEqual(errorsOf(transcript(marked, ...split, marked)), [{ line: 4, message: 'hex run of 96 or more digits (signature-sized) across the records on lines 2-4 (texts joined)' }]);
    // Marked records with at most one unmarked record between them still pass.
    assert.deepEqual(errorsOf(transcript(marked, ['output', PUB_HEX], marked, ['note', PUB_HEX], marked)), []);
  });

  it('does not lift the hex rule on a single line, nor any other rule', () => {
    for (const [text, re] of [
      [SIG_HEX, /^hex run of 96 .* in "text"$/],
      [`${JWT.slice(0, 20)}\n${JWT.slice(20)}`, /^JWT-shaped string .*line breaks removed/],
      [JWT, /^JWT-shaped string in "text"$/],
      ['Authorization: Bearer\nabc123', /^Bearer credential/],
      ['-----BEGIN PRIVATE KEY-----', /^PEM block/],
      [`${SIG_B64URL.slice(0, 40)}\n${SIG_B64URL.slice(40)}`, /^base64url run/],
      ['at 10:15:00', /^timestamp-like value/],
    ]) {
      const errors = errorsOf(transcript(['output', text, 'hex-across-lines']));
      assert.ok(errors.some((e) => re.test(e.message)), `${text}: ${JSON.stringify(errors)}`);
    }
  });

  it('does not let a seed through: --secret-file values are refused with the marker', () => {
    const secrets = secretsFromFile(KEY_FILE);
    const seed = KEYS[0].seed;
    const errors = errorsOf(transcript(['output', `${PUB_HEX}\n${seed}`, 'hex-across-lines']), { secrets });
    assert.deepEqual(errors, [{ line: 1, message: 'the value of recovery.test-key.json keys[0].seed appears in the record' }]);
  });

  it('refuses an unknown marker and a marker out of canonical order', () => {
    rejects(JSON.stringify({ step: 2, type: 'output', text: 'x', allow: 'everything' }), /^"allow" must be one of hex-across-lines$/);
    rejects(JSON.stringify({ step: 2, type: 'output', text: 'x', allow: ['hex-across-lines'] }), /^"allow" must be one of/);
    rejects(JSON.stringify({ step: 2, allow: 'hex-across-lines', type: 'output', text: 'x' }), /canonical form/);
  });
});

// The forms the checker built before the unindented one: each text, with
// its line feeds removed, with them replaced by spaces, and, for several
// records, those concatenated directly and joined with a space.
const oldForms = (...texts) => {
  const forms = texts.flatMap((t) => [t, t.replaceAll('\n', ''), t.replaceAll('\n', ' ')]);
  if (texts.length > 1) forms.push(texts.map((t) => t.replaceAll('\n', '')).join(''), texts.map((t) => t.replaceAll('\n', ' ')).join(' '));
  return forms;
};
const secretRulesIn = (forms) => SECRET_RULES.filter((rule) => forms.some((f) => (rule.test ? rule.test(f, true) : rule.re.test(f)))).map((rule) => rule.name);

describe('secret rules across indented continuation lines (the unindented form)', () => {
  const INDENT = ' '.repeat(10);
  const HEX48_A = createHash('sha256').update('first unrelated value').digest('hex').slice(0, 48);
  const HEX48_B = createHash('sha256').update('second unrelated value').digest('hex').slice(0, 48);
  const PUB2_HEX = createHash('sha256').update('second key').digest('hex');
  const HEX_RULE = 'hex run of 96 or more digits (signature-sized)';
  const B64_RULE = 'base64url run of 86 or more characters (signature-sized)';

  it('refuses a 128-digit hex signature whose second line is indented, which the older forms miss', () => {
    const text = `signature: ${SIG_HEX.slice(0, 64)}\n${INDENT}${SIG_HEX.slice(64)}`;
    assert.deepEqual(secretRulesIn(oldForms(text)), []);
    assert.deepEqual(errorsOf(transcript(['output', text])), [{ line: 1, message: `${HEX_RULE} in "text" with its line breaks removed` }]);
  });

  it('refuses it split over two adjacent records, in either direction, which the older forms miss', () => {
    for (const texts of [
      [`sig: ${SIG_HEX.slice(0, 48)}`, `${SIG_HEX.slice(48, 80)}\n${INDENT}${SIG_HEX.slice(80)}`],
      [`sig: ${SIG_HEX.slice(0, 40)}\n${INDENT}${SIG_HEX.slice(40, 80)}`, SIG_HEX.slice(80)],
    ]) {
      // No record alone and no older joined form reaches 96 digits.
      assert.deepEqual(secretRulesIn(oldForms(...texts)), [], JSON.stringify(texts));
      for (const t of texts) assert.deepEqual(errorsOf(transcript(['output', t])), [], t);
      assert.deepEqual(errorsOf(transcript(['caption', 'c'], ['output', texts[0]], ['output', texts[1]])), [
        { line: 3, message: `${HEX_RULE} across the records on lines 2-3 (texts joined)` },
      ]);
    }
  });

  it('refuses it split over a run of three output and note records', () => {
    const texts = [`sig: ${SIG_HEX.slice(0, 40)}`, `${SIG_HEX.slice(40, 70)}\n${INDENT}${SIG_HEX.slice(70, 90)}`, `${SIG_HEX.slice(90)}`];
    assert.deepEqual(secretRulesIn(oldForms(...texts)), []);
    assert.deepEqual(errorsOf(transcript(['command', 'x'], ['output', texts[0]], ['note', texts[1]], ['output', texts[2]])), [
      { line: 4, message: `${HEX_RULE} across the records on lines 2-4 (texts joined)` },
    ]);
  });

  it('refuses a base64url signature over indented lines, which the older forms miss', () => {
    assert.ok(/[A-Z]/.test(SIG_B64URL) && /[a-z]/.test(SIG_B64URL) && /[0-9]/.test(SIG_B64URL));
    const text = `sig:\n${INDENT}${SIG_B64URL.slice(0, 43)}\n${INDENT}${SIG_B64URL.slice(43)}`;
    assert.deepEqual(secretRulesIn(oldForms(text)), []);
    assert.deepEqual(errorsOf(transcript(['output', text])), [{ line: 1, message: `${B64_RULE} in "text" with its line breaks removed` }]);
  });

  it('lets the allow marker lift the hex rule from it: two 64-digit public keys on indented lines', () => {
    const text = `public keys:\n${INDENT}${PUB_HEX}\n${INDENT}${PUB2_HEX}`;
    assert.deepEqual(secretRulesIn(oldForms(text)), []);
    assert.deepEqual(errorsOf(transcript(['output', text])), [{ line: 1, message: `${HEX_RULE} in "text" with its line breaks removed` }]);
    assert.deepEqual(errorsOf(transcript(['output', text, 'hex-across-lines'])), []);
    // Never from a pair of unmarked records beside the marked one.
    const pair = [`sig: ${SIG_HEX.slice(0, 48)}`, `${SIG_HEX.slice(48, 80)}\n${INDENT}${SIG_HEX.slice(80)}`];
    assert.deepEqual(errorsOf(transcript(['output', text, 'hex-across-lines'], ['output', pair[0]], ['output', pair[1]])), [
      { line: 3, message: `${HEX_RULE} across the records on lines 2-3 (texts joined)` },
    ]);
  });

  it('accepts unrelated values the indentation does not join: spaces elsewhere are kept', () => {
    for (const records of [
      // Two 48-digit values side by side on an indented line.
      [['output', `digests:\n${INDENT}${HEX48_A} ${HEX48_B}`]],
      [['output', `digests:\n${INDENT}${HEX48_A}   ${HEX48_B}\n${INDENT}done`]],
      // Each on its own indented line, a label before the second.
      [['output', `digests:\n${INDENT}first ${HEX48_A}\n${INDENT}second ${HEX48_B}`]],
      // A record's own leading spaces are kept.
      [['output', `first: ${HEX48_A}`], ['output', `${INDENT}${HEX48_B}`]],
      [['output', `first:\n${INDENT}${HEX48_A}`], ['note', `${INDENT}${HEX48_B}\n${INDENT}end`]],
      // Two 50-character base64url values side by side.
      [['output', `ids:\n${INDENT}${SIG_B64URL.slice(0, 50)} ${SIG_B64URL.slice(36)}`]],
    ]) {
      assert.deepEqual(errorsOf(transcript(...records)), [], JSON.stringify(records));
    }
  });

  it('refuses a --secret-file or --secret-env value wrapped over an indented line', () => {
    const fileSecrets = secretsFromFile(KEY_FILE);
    const seed = KEYS[0].seed;
    const label = 'recovery.test-key.json keys[0].seed';
    const text = `seed: ${seed.slice(0, 32)}\n${INDENT}${seed.slice(32)}`;
    assert.ok(oldForms(text).every((f) => !f.includes(seed)));
    assert.deepEqual(errorsOf(transcript(['output', text]), { secrets: fileSecrets }), [{ line: 1, message: `the value of ${label} in "text" with its line breaks removed` }]);
    const envSecrets = new Map([['DEMO_SECRET', 'not-a-real-secret-42']]);
    assert.deepEqual(errorsOf(transcript(['output', `pw: not-a-real-\n${INDENT}secret-42`]), { secrets: envSecrets }), [
      { line: 1, message: 'the value of DEMO_SECRET in "text" with its line breaks removed' },
    ]);
    const split = ['pw: not-a-real', `-secret\n${INDENT}-42`];
    assert.ok(oldForms(...split).every((f) => !f.includes('not-a-real-secret-42')));
    assert.deepEqual(errorsOf(transcript(['output', split[0]], ['output', split[1]]), { secrets: envSecrets }), [
      { line: 2, message: 'the value of DEMO_SECRET across the records on lines 1-2 (texts joined)' },
    ]);
  });

  it('still applies the timestamp rules to each line only', () => {
    accepts(rec(2, 'output', `ends 10:15\n${INDENT}:00 later`));
  });
});

describe('--secret-file', () => {
  const secrets = secretsFromFile(KEY_FILE);

  it('reads every keys[].seed of the committed test keys, and no public key', () => {
    assert.deepEqual([...secrets.keys()], KEYS.map((_, i) => `recovery.test-key.json keys[${i}].seed`));
    assert.deepEqual([...secrets.values()], KEYS.map((k) => k.seed));
  });

  it('refuses each seed as hex in either case, base64 and base64url, alone, wrapped or split', () => {
    for (const [i, k] of KEYS.entries()) {
      const label = `recovery.test-key.json keys[${i}].seed`;
      const bytes = Buffer.from(k.seed, 'hex');
      for (const shown of [k.seed, k.seed.toUpperCase(), bytes.toString('base64'), bytes.toString('base64url')]) {
        assert.ok(secretVariants(k.seed).includes(shown));
        assert.deepEqual(errorsOf(transcript(['output', `seed: ${shown}`]), { secrets }), [{ line: 1, message: `the value of ${label} appears in the record` }]);
      }
      assert.deepEqual(errorsOf(transcript(['output', `${k.seed.slice(0, 32)}\n${k.seed.slice(32)}`]), { secrets }), [
        { line: 1, message: `the value of ${label} in "text" with its line breaks removed` },
      ]);
      assert.deepEqual(errorsOf(transcript(['output', k.seed.slice(0, 10)], ['output', k.seed.slice(10)]), { secrets }), [
        { line: 2, message: `the value of ${label} across the records on lines 1-2 (texts joined)` },
      ]);
      assert.deepEqual(errorsOf(transcript(['output', `public_key: ${k.public_key}`]), { secrets }), []);
    }
  });

  it('refuses a file it cannot use (usage error)', () => {
    const none = join(TMP, 'none.json');
    writeFileSync(none, '{"keys":[{"public_key":"abcdefabcdef"}]}');
    const short = join(TMP, 'short.json');
    writeFileSync(short, '{"seed":"abc"}');
    const bad = join(TMP, 'bad.json');
    writeFileSync(bad, 'not json');
    for (const f of [none, short, bad, join(TMP, 'missing.json')]) assert.throws(() => secretsFromFile(f), /--secret-file/);
  });
});

// PEM values of a --secret-file. The keys are made of hash bytes, not real
// keys; the BEGIN and END lines are built from a label so no file holds a
// literal private-key header.
const pemOf = (label, lines, eol = '\n') => [`-----BEGIN ${label}-----`, ...lines, `-----END ${label}-----`].join(eol);
const wrapAt = (text, width) => text.match(new RegExp(`.{1,${width}}`, 'g'));
const hashBytes = (seed, n) => {
  let out = Buffer.alloc(0);
  for (let i = 0; out.length < n; i++) out = Buffer.concat([out, createHash('sha256').update(`${seed}-${i}`).digest()]);
  return out.subarray(0, n);
};

describe('--secret-file PEM values: body lines, joined body and DER hex', () => {
  // 195 bytes: 260 base64 characters, four 64-character lines and one of 4.
  const DER = hashBytes('pem-key', 195);
  const BODY = DER.toString('base64');
  const LINES = wrapAt(BODY, 64);
  // 45 bytes: one 60-character line, and 90 hex digits (under the 96-digit
  // hex rule, so only the value rule can refuse it).
  const SMALL = hashBytes('pem-small', 45);
  // 42 bytes: 56 base64 characters, wrapped in lines of 7 and of 8.
  const SHORT = hashBytes('pem-short', 42);
  const SHORT_BODY = SHORT.toString('base64');
  const IV = createHash('md5').update('pem-iv').digest('hex').toUpperCase();
  const LEGACY_HEADERS = ['Proc-Type: 4,ENCRYPTED', `DEK-Info: AES-128-CBC,${IV}`, ''];
  const PEMS = {
    key: pemOf('PRIVATE KEY', LINES),
    small: pemOf('EC PRIVATE KEY', [SMALL.toString('base64')]),
    by7: pemOf('PRIVATE KEY', wrapAt(SHORT_BODY, 7)),
    by8: pemOf('PRIVATE KEY', wrapAt(SHORT_BODY, 8)),
    chain: `${pemOf('CERTIFICATE', wrapAt(hashBytes('pem-cert', 96).toString('base64'), 64))}\n${pemOf('PRIVATE KEY', [SMALL.toString('base64')])}\n`,
    encrypted: pemOf('ENCRYPTED PRIVATE KEY', LINES),
    legacy: pemOf('RSA PRIVATE KEY', [...LEGACY_HEADERS, ...LINES]),
    crlf: pemOf('PRIVATE KEY', LINES, '\r\n'),
  };
  // One --secret-file per PEM, each value under `private_key`.
  const secretsOf = (name) => {
    const path = join(TMP, `pem-${name}.test-key.json`);
    writeFileSync(path, JSON.stringify({ private_key: PEMS[name] }));
    return secretsFromFile(path);
  };
  const appears = (name, line = 1) => [{ line, message: `the value of pem-${name}.test-key.json private_key appears in the record` }];

  it('the fixtures have the shapes the tests rely on', () => {
    assert.deepEqual(LINES.map((l) => l.length), [64, 64, 64, 64, 4]);
    assert.equal(SMALL.toString('hex').length, 90);
    assert.ok(wrapAt(SHORT_BODY, 7).every((l) => l.length === 7));
    assert.ok(wrapAt(SHORT_BODY, 8).every((l) => l.length === 8));
    // So the DER's base64url differs from the body.
    for (const b of [BODY, SMALL.toString('base64'), SHORT_BODY]) assert.match(b, /[+/]/);
  });

  it('registers each body line of 8 characters or more, the joined body and the DER bytes as hex in either case and base64url', () => {
    const sorted = (xs) => [...new Set(xs)].sort();
    const whole = (v) => [v, JSON.stringify(v).slice(1, -1)];
    const der = (bytes) => [bytes.toString('hex'), bytes.toString('hex').toUpperCase(), bytes.toString('base64url')];
    assert.deepEqual(sorted(secretVariants(PEMS.key)), sorted([...whole(PEMS.key), ...LINES.slice(0, 4), BODY, ...der(DER)]));
    assert.deepEqual(sorted(secretVariants(PEMS.by7)), sorted([...whole(PEMS.by7), SHORT_BODY, ...der(SHORT)]));
    assert.deepEqual(sorted(secretVariants(PEMS.legacy)), sorted([...whole(PEMS.legacy), ...LINES.slice(0, 4), BODY, ...der(DER)]));
    // A PEM written into a JSON string escaped twice: literal \n or \r\n.
    for (const eol of ['\\n', '\\r\\n']) {
      const v = pemOf('PRIVATE KEY', LINES, eol);
      assert.deepEqual(sorted(secretVariants(v)), sorted([...whole(v), ...LINES.slice(0, 4), BODY, ...der(DER)]), eol);
    }
  });

  it('refuses a body line in a text field, alone or in an error quote', () => {
    const secrets = secretsOf('key');
    for (const line of LINES.slice(0, 4)) {
      assert.deepEqual(errorsOf(transcript(['output', line]), { secrets }), appears('key'));
      assert.deepEqual(errorsOf(transcript(['output', `Error: invalid key: error: "${line}"`]), { secrets }), appears('key'));
      assert.deepEqual(errorsOf(transcript(['note', `pki_types::pem::Error(${JSON.stringify(line)})`]), { secrets }), appears('key'));
    }
  });

  it('refuses a body line wrapped over lines or split over records (the existing joined forms)', () => {
    const secrets = secretsOf('key');
    const line = LINES[1];
    assert.deepEqual(errorsOf(transcript(['output', `${line.slice(0, 30)}\n${line.slice(30)}`]), { secrets }), [
      { line: 1, message: 'the value of pem-key.test-key.json private_key in "text" with its line breaks removed' },
    ]);
    assert.deepEqual(errorsOf(transcript(['output', line.slice(0, 30)], ['output', line.slice(30)]), { secrets }), [
      { line: 2, message: 'the value of pem-key.test-key.json private_key across the records on lines 1-2 (texts joined)' },
    ]);
  });

  it('refuses the joined body even when every body line is shorter than 8 characters', () => {
    const secrets = secretsOf('by7');
    assert.deepEqual(errorsOf(transcript(['output', `body: ${SHORT_BODY}`]), { secrets }), appears('by7'));
    assert.deepEqual(errorsOf(transcript(['output', SHORT_BODY.slice(0, 28)], ['output', SHORT_BODY.slice(28)]), { secrets }), [
      { line: 2, message: 'the value of pem-by7.test-key.json private_key across the records on lines 1-2 (texts joined)' },
    ]);
  });

  it('refuses the DER bytes as hex in either case and as base64url', () => {
    for (const form of [SMALL.toString('hex'), SMALL.toString('hex').toUpperCase(), SMALL.toString('base64url')]) {
      assert.deepEqual(errorsOf(transcript(['output', `der: ${form}`]), { secrets: secretsOf('small') }), appears('small'), form);
    }
    const hex = DER.toString('hex');
    const errors = errorsOf(transcript(['output', wrapAt(hex, 100).join('\n')]), { secrets: secretsOf('key') });
    assert.ok(errors.some((e) => e.message === 'the value of pem-key.test-key.json private_key in "text" with its line breaks removed'), JSON.stringify(errors));
  });

  it('does not register a body line shorter than 8 characters (7 passes, 8 is refused)', () => {
    const line7 = wrapAt(SHORT_BODY, 7)[2];
    const line8 = wrapAt(SHORT_BODY, 8)[2];
    assert.deepEqual(errorsOf(transcript(['output', `x ${line7} y`]), { secrets: secretsOf('by7') }), []);
    assert.deepEqual(errorsOf(transcript(['output', `x ${line8} y`]), { secrets: secretsOf('by8') }), appears('by8'));
    // The 4-character last line of the key passes too.
    assert.deepEqual(errorsOf(transcript(['output', `x ${LINES[4]} y`]), { secrets: secretsOf('key') }), []);
  });

  it('registers every section of a value that holds several PEM blocks, each on its own', () => {
    const secrets = secretsOf('chain');
    const cert = wrapAt(hashBytes('pem-cert', 96).toString('base64'), 64);
    assert.deepEqual(errorsOf(transcript(['output', cert[1]]), { secrets }), appears('chain'));
    assert.deepEqual(errorsOf(transcript(['output', SMALL.toString('base64')]), { secrets }), appears('chain'));
    assert.deepEqual(errorsOf(transcript(['output', SMALL.toString('hex')]), { secrets }), appears('chain'));
    // Blocks collapsed onto one line (as in an environment variable), each
    // body between blanks: the first END line does not run into the second
    // block.
    const certBody = hashBytes('pem-cert', 96).toString('base64');
    const oneLine = `-----BEGIN CERTIFICATE----- ${certBody} -----END CERTIFICATE----- -----BEGIN PRIVATE KEY----- ${SMALL.toString('base64')} -----END PRIVATE KEY-----`;
    for (const form of [certBody, SMALL.toString('base64'), SMALL.toString('hex')]) assert.ok(secretVariants(oneLine).includes(form), form);
    // Each block's joined body and DER are its own, not a run to a later END.
    const variants = secretVariants(PEMS.chain);
    for (const bytes of [hashBytes('pem-cert', 96), SMALL]) {
      for (const form of [bytes.toString('base64'), bytes.toString('hex')]) assert.ok(variants.includes(form), form);
    }
  });

  it('registers the base64 body of an encrypted key, and not the headers of a legacy one', () => {
    for (const name of ['encrypted', 'legacy']) {
      assert.deepEqual(errorsOf(transcript(['output', LINES[2]]), { secrets: secretsOf(name) }), appears(name));
    }
    const secrets = secretsOf('legacy');
    // The DER hex is of the body alone: the headers are not part of it.
    const errors = errorsOf(transcript(['output', wrapAt(DER.toString('hex'), 100).join('\n')]), { secrets });
    assert.ok(errors.some((e) => e.message === 'the value of pem-legacy.test-key.json private_key in "text" with its line breaks removed'), JSON.stringify(errors));
    assert.deepEqual(errorsOf(transcript(['output', LEGACY_HEADERS.slice(0, 2).join('\n')]), { secrets }), []);
  });

  it('reads a PEM value with CRLF line ends', () => {
    assert.deepEqual(errorsOf(transcript(['output', LINES[0]]), { secrets: secretsOf('crlf') }), appears('crlf'));
  });

  it('reads a PEM value whose line ends are a literal \\n (escaped twice in the JSON file)', () => {
    const path = join(TMP, 'pem-escaped.test-key.json');
    writeFileSync(path, JSON.stringify({ private_key: pemOf('PRIVATE KEY', LINES, '\\n') }));
    const secrets = secretsFromFile(path);
    assert.ok(secrets.get('pem-escaped.test-key.json private_key').includes('-----\\n'));
    assert.deepEqual(errorsOf(transcript(['output', LINES[1]]), { secrets }), appears('escaped'));
    assert.deepEqual(errorsOf(transcript(['output', `error: ${JSON.stringify(LINES[2])}`]), { secrets }), appears('escaped'));
  });

  it('skips the DER hex when the joined body is not base64', () => {
    // Lengths that are not a multiple of 4, and padding inside the body.
    for (const lines of [['abcdefghi'], ['abcdefgh', 'ijklmnopq'], ['abcdefg=', 'hijklmno']]) {
      const sorted = (xs) => [...new Set(xs)].sort();
      assert.deepEqual(sorted(secretVariants(pemOf('PRIVATE KEY', lines)).slice(2)), sorted([...lines, lines.join('')]), String(lines));
    }
  });

  it('leaves a value that is not a PEM block as before', () => {
    const seed = KEYS[0].seed;
    const bytes = Buffer.from(seed, 'hex');
    assert.deepEqual(secretVariants(seed), [seed, seed.toUpperCase(), bytes.toString('base64'), bytes.toString('base64').replace(/=+$/, ''), bytes.toString('base64url')].filter((v, i, a) => a.indexOf(v) === i));
    assert.deepEqual(secretVariants('a password, not a PEM'), ['a password, not a PEM']);
    // A BEGIN line with no END line is not a block: only the whole value.
    const open = `-----BEGIN PRIVATE KEY-----\n${LINES[0]}\n${LINES[1]}`;
    assert.deepEqual(secretVariants(open), [open, JSON.stringify(open).slice(1, -1)]);
    // A body line of such a value still passes, as before.
    const path = join(TMP, 'pem-open.test-key.json');
    writeFileSync(path, JSON.stringify({ private_key: open }));
    assert.deepEqual(errorsOf(transcript(['output', LINES[0]]), { secrets: secretsFromFile(path) }), []);
  });

  // A value is configuration, read whole, so its size is not capped. Each
  // shape cost seconds at 16 KiB (cubic) before the scan was linear; at 256
  // KiB a quadratic scan would too. The scan's bound is relative, so that a
  // quadratic scan fails it on a fast machine too: a value 16 times as long
  // may take at most 64 times as long (linear: about 16; quadratic: about
  // 256), each time the fastest of three runs, and 1 ms at least for the
  // short value, so that timer noise on a scan of microseconds cannot fail
  // it. The whole check keeps the generous absolute bound.
  it('reads a pathological value in linear time', () => {
    const one = `${rec(0, 'output', 'hello')}\n`;
    const shapes = {
      'BEGIN repeated on one line': (n) => '-----BEGIN '.repeat(n / 11),
      'BEGIN X----- repeated on one line': (n) => '-----BEGIN X-----'.repeat(n / 17),
      'BEGIN then dashes': (n) => `-----BEGIN ${'-'.repeat(n)}`,
      'BEGINs, then END lines that never close': (n) => `${'-----BEGIN X-----'.repeat(n / 34)}${'-----END X\n'.repeat(n / 22)}`,
      'BEGIN and an unclosed END alternating': (n) => '-----BEGIN X----------END X '.repeat(n / 28),
      'BEGIN with a long label': (n) => `-----BEGIN ${'A'.repeat(n)}`,
      'many small blocks': (n) => `-----BEGIN X-----\nQUJDREVGR0g=\n-----END X-----\n`.repeat(n / 46),
      // A value that holds a closed END line, so a scan cannot stop early
      // for want of one, and after it BEGIN lines that no END line follows:
      // a scan that looks for each BEGIN's END to the end of the value is
      // quadratic here.
      'a closed END line, then BEGIN lines with no END': (n) => `-----END X-----\n${'-----BEGIN X-----\n'.repeat(n / 18)}`,
    };
    const scanMs = (value) => {
      let fastest = Infinity;
      for (let run = 0; run < 3; run++) {
        const start = process.hrtime.bigint();
        secretVariants(value);
        fastest = Math.min(fastest, Number(process.hrtime.bigint() - start) / 1e6);
      }
      return fastest;
    };
    const [SHORT, LONG] = [16 * 1024, 256 * 1024];
    for (const [name, make] of Object.entries(shapes)) {
      const short = scanMs(make(SHORT));
      const long = scanMs(make(LONG));
      assert.ok(long <= 64 * Math.max(short, 1), `${name}: ${long.toFixed(1)} ms at ${LONG} characters, ${short.toFixed(1)} ms at ${SHORT}`);
      for (const n of [SHORT, LONG]) {
        const value = make(n);
        const start = process.hrtime.bigint();
        check(one, { secrets: new Map([['k', value]]) });
        const ms = Number(process.hrtime.bigint() - start) / 1e6;
        assert.ok(ms < 2000, `${name}, ${value.length} characters: ${ms.toFixed(0)} ms`);
      }
    }
  });

  // An END line is `-----END <label>-----`: one whose label is not closed
  // ends no block. A value whose only END line is such is not a block (only
  // the whole value is registered, as for a BEGIN line with no END), and a
  // closed END line after it ends the block there, the unclosed one being
  // no body line.
  it('does not end a block at an END line whose label is not closed', () => {
    const open = `-----BEGIN PRIVATE KEY-----\n${LINES[0]}\n${LINES[1]}\n-----END PRIVATE KEY\n`;
    assert.deepEqual(secretVariants(open), [open, JSON.stringify(open).slice(1, -1)]);
    const closed = `${open}${LINES[2]}\n-----END PRIVATE KEY-----`;
    const body = LINES.slice(0, 3).join('');
    const der = Buffer.from(body, 'base64');
    const sorted = (xs) => [...new Set(xs)].sort();
    assert.deepEqual(sorted(secretVariants(closed).slice(2)), sorted([...LINES.slice(0, 3), body, der.toString('hex'), der.toString('hex').toUpperCase(), der.toString('base64url')]));
  });

  it('reads a value of 300000 body lines without running out of stack', () => {
    const lines = Array.from({ length: 300_000 }, (_, i) => Buffer.from(String(i).padStart(9, '0')).toString('base64'));
    const value = pemOf('PRIVATE KEY', lines);
    const variants = secretVariants(value);
    assert.ok(variants.includes(lines[150_000]) && variants.includes(lines.join('')));
    assert.deepEqual(errorsOf(transcript(['output', `x ${lines[150_000]} y`]), { secrets: new Map([['k', value]]) }), [{ line: 1, message: 'the value of k appears in the record' }]);
  });

  it('the check CLI never prints a PEM value, a body line, the joined body or the DER hex', () => {
    // The file name holds a body line, so the label is <secret 1>, not the name.
    const line = 'DummyPemBodyLineForTheLabelTest0';
    const body = `${line}${SMALL.toString('base64')}`;
    const der = Buffer.from(body, 'base64');
    const pem = pemOf('PRIVATE KEY', [line, SMALL.toString('base64')]);
    const keyFile = join(TMP, `${line}.json`);
    writeFileSync(keyFile, JSON.stringify({ private_key: pem }));
    const path = join(TMP, 'pem-echo.jsonl');
    writeFileSync(
      path,
      transcript(['output', line], ['caption', 'c'], ['output', `error: "${SMALL.toString('base64')}"`], ['caption', 'c'], ['output', wrapAt(body, 46).join('\n')], ['caption', 'c'], ['output', wrapAt(der.toString('hex'), 100).join('\n')]),
    );
    const r = spawnSync(process.execPath, [SCRIPT, 'check', '--secret-file', keyFile, path], { encoding: 'utf8', env: { PATH: process.env.PATH } });
    assert.equal(r.status, 1);
    const printed = r.stdout + r.stderr;
    assert.ok(printed.includes(`${path}:1: the value of <secret 1> appears in the record`), printed);
    assert.ok(printed.includes(`${path}:3: the value of <secret 1> appears in the record`), printed);
    assert.ok(printed.includes(`${path}:5: the value of <secret 1>`), printed);
    assert.ok(printed.includes(`${path}:7: the value of <secret 1>`), printed);
    for (const needle of [pem, line, line.slice(0, 16), SMALL.toString('base64'), body, der.toString('hex'), der.toString('hex').slice(0, 40)]) {
      assert.ok(!printed.includes(needle), `printed ${needle}:\n${printed}`);
    }
  });
});

describe('JSON syntax position', () => {
  it('agrees with JSON.parse on validity, for every one-character deletion of the sample records', () => {
    const lines = readFileSync(SAMPLE, 'utf8').trimEnd().split('\n').concat(['{"a":[1,2.5e-3,true,null,{"b":"\\u00e9\\n"}]}', '[]', '{}']);
    let checked = 0;
    for (const line of lines) {
      for (let i = 0; i <= line.length; i++) {
        const text = line.slice(0, i) + line.slice(i + 1);
        let valid = true;
        try {
          JSON.parse(text);
        } catch {
          valid = false;
        }
        assert.equal(jsonErrorOffset(text) === -1, valid, text);
        checked++;
      }
    }
    assert.ok(checked > 500);
  });
});

describe('diagnostics never echo the input', () => {
  const SECRET_JWT = 'eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJkdW1teSJ9.ZHVtbXlzaWduYXR1cmU';
  const SECRET_BEARER = 'dummyBearer0123456789abcdef';
  const SECRET_ENV = 'dummy-env-secret-987654';
  // Pieces that must not appear: each value and a fragment of it.
  const NEEDLES = [SECRET_JWT, SECRET_JWT.slice(0, 16), SECRET_JWT.slice(-12), SECRET_BEARER, SECRET_BEARER.slice(5, 20), SECRET_ENV, SECRET_ENV.slice(0, 12), 'not-a-real-field-name', 'dummy-type-name'];
  const LINES = [
    JSON.stringify({ step: 0, type: 'caption', text: 'c', [SECRET_JWT]: 1 }),
    JSON.stringify({ step: 0, type: 'caption', text: 'c', 'not-a-real-field-name': SECRET_BEARER }),
    JSON.stringify({ step: SECRET_JWT, type: 'output', text: 'x' }),
    JSON.stringify({ step: 1, type: SECRET_JWT, text: 'x' }),
    JSON.stringify({ step: 2, type: 'output', text: 'x', allow: SECRET_ENV }),
    `{"step":3,"type":"output","text":"${SECRET_JWT}`,
    `${SECRET_BEARER} ${SECRET_JWT}`,
    `{"step":4,"type":"output","text":"x" ${SECRET_ENV}}`,
    rec(5, 'output', `token ${SECRET_JWT}`),
    rec(6, 'output', `Authorization: Bearer ${SECRET_BEARER}`),
    rec(7, 'output', `Bearer ${SECRET_BEARER}`),
    rec(8, 'output', `env ${SECRET_ENV}`),
    rec(9, 'output', `${SECRET_JWT.slice(0, 20)}\n${SECRET_JWT.slice(20)}`),
    JSON.stringify({ step: 10, type: 'output', text: SECRET_ENV, [SECRET_ENV]: SECRET_JWT }),
    JSON.stringify({ step: '11', type: 'output', text: 'x' }).replace('"11"', `"${SECRET_ENV}"`),
    // An unknown type on a multi-line text: neither message may name it.
    JSON.stringify({ step: 12, type: 'dummy-type-name', text: 'a\nb' }),
  ];

  it('the check CLI prints line numbers and rule names only', () => {
    const path = join(TMP, 'echo.jsonl');
    writeFileSync(path, `${LINES.join('\n')}\n${SECRET_ENV}`);
    const r = spawnSync(process.execPath, [SCRIPT, 'check', '--secret-env', 'DUMMY_SECRET', path], {
      encoding: 'utf8',
      env: { PATH: process.env.PATH, DUMMY_SECRET: SECRET_ENV },
    });
    assert.equal(r.status, 1);
    const printed = r.stdout + r.stderr;
    assert.ok(printed.split('\n').filter((l) => l.startsWith(`${path}:`)).length >= LINES.length, printed);
    for (const needle of NEEDLES) assert.ok(!printed.includes(needle), `printed ${needle}:\n${printed}`);
  });

  it('the render CLI, which validates first, prints no input either', () => {
    const path = join(TMP, 'echo-render.jsonl');
    writeFileSync(path, `${LINES.join('\n')}\n`);
    const r = spawnSync(process.execPath, [join(HERE, 'render.mjs'), path, '--out', join(TMP, 'echo-out')], { encoding: 'utf8', env: { PATH: process.env.PATH } });
    assert.equal(r.status, 1);
    const printed = r.stdout + r.stderr;
    assert.ok(printed.includes(`${path}:1:`), printed);
    for (const needle of NEEDLES) assert.ok(!printed.includes(needle), `printed ${needle}:\n${printed}`);
  });

  it('secrets whose display labels coincide are all kept (two secret files of the same name, one per directory)', () => {
    const a = join(TMP, 'dir-a');
    const b = join(TMP, 'dir-b');
    mkdirSync(a);
    mkdirSync(b);
    const first = 'first-seed-aaaa1111';
    const second = 'second-seed-bbbb2222';
    writeFileSync(join(a, 'same.test-key.json'), JSON.stringify({ keys: [{ seed: first }] }));
    writeFileSync(join(b, 'same.test-key.json'), JSON.stringify({ keys: [{ seed: second }] }));
    const merged = new Map();
    for (const f of [join(a, 'same.test-key.json'), join(b, 'same.test-key.json')]) mergeSecrets(merged, secretsFromFile(f));
    assert.deepEqual([...merged.values()].sort(), [first, second].sort());
    // the same file given twice is not duplicated
    mergeSecrets(merged, secretsFromFile(join(a, 'same.test-key.json')));
    assert.equal(merged.size, 2);
    for (const [n, [seed, other]] of [[first, second], [second, first]].entries()) {
      const leak = join(TMP, `coincide-${n}.jsonl`);
      writeFileSync(leak, `${rec(0, 'output', `seed ${seed}`)}\n`);
      const r = spawnSync(process.execPath, [SCRIPT, 'check', '--secret-file', join(a, 'same.test-key.json'), '--secret-file', join(b, 'same.test-key.json'), leak], { encoding: 'utf8', env: { PATH: process.env.PATH } });
      assert.equal(r.status, 1, `${seed}: ${r.stderr}`);
      assert.ok(!(r.stdout + r.stderr).includes(seed) && !(r.stdout + r.stderr).includes(other));
      const render = spawnSync(process.execPath, [join(HERE, 'render.mjs'), leak, '--out', join(TMP, `coincide-out-${n}`), '--secret-file', join(a, 'same.test-key.json'), '--secret-file', join(b, 'same.test-key.json')], { encoding: 'utf8', env: { PATH: process.env.PATH } });
      assert.equal(render.status, 1, render.stderr);
    }
  });

  it('an Authorization value with a backslash inside it is checked whole, not cut at the backslash', () => {
    for (const text of ['Authorization: Bearer <redacted>\\abc', 'Authorization: Bearer <redacted>\\', 'proxy-authorization: Bearer <redacted>\\x1']) {
      assert.ok(hasBearerCredential(text), text);
    }
    // an escaped quote still ends the value (JSON-escaped fields)
    assert.ok(!hasBearerCredential('{\\"Authorization\\": \\"Bearer <redacted>\\"}'));
  });

  it('an Authorization value ends at a backslash only when it starts a JSON escape', () => {
    // Not a JSON escape (\a): the backslash and what follows are the value.
    assert.ok(hasBearerCredential('Authorization: Bearer <redacted>\\a1b2c3'));
    // A JSON escape inside the quoted value continues the same string.
    assert.ok(hasBearerCredential('{"authorization": "Bearer <redacted>\\nabc"}'));
    assert.ok(hasBearerCredential('{"authorization": "Bearer <redacted>\\u0041bc"}'));
    assert.ok(hasBearerCredential('{"authorization": "Bearer <redacted>\\"abc"}'));
    assert.ok(hasBearerCredential("{'authorization': 'Bearer <redacted>\\tx'}"));
    // The closing quote, escaped or not, ends it.
    assert.ok(!hasBearerCredential('{\\"Authorization\\": \\"Bearer <redacted>\\"}'));
    assert.ok(!hasBearerCredential('{"authorization": "Bearer <redacted>"}'));
    assert.ok(!hasBearerCredential("{'authorization': 'Bearer <redacted>'}"));
    // A blank still ends a quoted value; only a JSON escape continues it.
    assert.ok(!hasBearerCredential('{"authorization": "Bearer <redacted> (redacted by the client)"}'));
    // Unquoted, an escape that decodes to a blank ends the value: an escaped
    // line break in text.
    assert.ok(!hasBearerCredential('Authorization: Bearer <redacted>\\nHost: example.test'));
    // In a record, as the checker reads it.
    const { errors } = check(`${rec(0, 'output', '{"authorization": "Bearer <redacted>\\nabc"}')}\n`);
    assert.equal(errors.length, 1);
    assert.match(errors[0].message, /Bearer/);
    assert.equal(check(`${rec(0, 'output', '{\\"Authorization\\": \\"Bearer <redacted>\\"}')}\n`).errors.length, 0);
  });

  it('an Authorization value ends only at an escape that decodes to a blank or a quote: \\n \\r \\t \\" \\\'', () => {
    // An unquoted header inside a JSON string (`"Authorization: Bearer ..."`):
    // the escapes that decode to a terminator end the value.
    for (const esc of ['\\n', '\\r', '\\t', '\\"', "\\'"]) {
      const text = `{"h": "Authorization: Bearer <redacted>${esc}rest"}`;
      assert.equal(hasBearerCredential(text), false, text);
    }
    // Every other escape decodes to a character of the value: refused.
    for (const esc of ['\\/', '\\\\', '\\b', '\\f', '\\u0041']) {
      for (const text of [`Authorization: Bearer <redacted>${esc}abc`, `{"h": "Authorization: Bearer <redacted>${esc}abc"}`]) {
        assert.equal(hasBearerCredential(text), true, text);
        assert.equal(check(`${rec(0, 'output', text)}\n`).errors.length, 1, text);
      }
    }
    // An escaped backslash at the very end is part of the value too.
    assert.ok(hasBearerCredential('Authorization: Bearer <redacted>\\\\'));
    // `\\n` is an escaped backslash then n: the backslash is in the value.
    assert.ok(hasBearerCredential('Authorization: Bearer <redacted>\\\\nabc'));
  });

  it('an upper-case escape letter does not end an Authorization value (no case-insensitive escape check)', () => {
    for (const esc of ['\\U1b2c3', '\\N', '\\R', '\\T', '\\B', '\\F', '\\U0041']) {
      const text = `Authorization: Bearer <redacted>${esc}`;
      assert.equal(hasBearerCredential(text), true, text);
      rejects(rec(2, 'output', text), /^Bearer credential in "text"$/);
    }
    // The field and scheme names still match in any case.
    for (const text of ['AUTHORIZATION: BEARER abc', 'Proxy-AUTHORIZATION: bEaReR abc', 'pRoXy-authorization: Bearer x']) {
      assert.equal(hasBearerCredential(text), true, text);
    }
    for (const text of ['AUTHORIZATION: BEARER <redacted>', 'PROXY-AUTHORIZATION: bearer <redacted>\\nnext']) {
      assert.equal(hasBearerCredential(text), false, text);
    }
  });

  it('scanJson keeps every entry of an object, duplicate keys included, in file order', () => {
    const doc = scanJson('{"seed":"one-1111aaaa","x":[1,-2.5e1,true,null,"a\\u0041\\n"],"seed":"two-2222bbbb","o":{}}');
    assert.ok(doc instanceof JsonObject);
    assert.deepEqual(doc.entries.map(([k]) => k), ['seed', 'x', 'seed', 'o']);
    assert.deepEqual(doc.entries[1][1], [1, -25, true, null, 'aA\n']);
    assert.deepEqual([doc.entries[0][1], doc.entries[2][1]], ['one-1111aaaa', 'two-2222bbbb']);
    assert.deepEqual(doc.entries[3][1].entries, []);
    assert.throws(() => scanJson('{"a":1,}'), (at) => at === 7);
    assert.equal(jsonErrorOffset('{"a":1,}'), 7);
    assert.equal(jsonErrorOffset('[1,2]'), -1);
  });

  it('a key repeated in one secret file keeps both values (JSON.parse keeps only the last)', () => {
    const first = 'dropped-by-json-parse-1111';
    const second = 'kept-by-json-parse-2222';
    const dup = join(TMP, 'dup.test-key.json');
    writeFileSync(dup, `{"keys":[{"seed":"${first}"}],"keys":[{"seed":"${second}"}],"seed":"${first}x","seed":"${second}x"}`);
    assert.deepEqual(
      [...secretsFromFile(dup)],
      [
        ['dup.test-key.json keys[0].seed', first],
        ['dup.test-key.json keys[0].seed #2', second],
        ['dup.test-key.json seed', `${first}x`],
        ['dup.test-key.json seed #2', `${second}x`],
      ],
    );
    const leak = join(TMP, 'dup-leak.jsonl');
    writeFileSync(leak, `${rec(0, 'output', `seed ${first}`)}\n`);
    const r = spawnSync(process.execPath, [SCRIPT, 'check', '--secret-file', dup, leak], { encoding: 'utf8', env: { PATH: process.env.PATH } });
    assert.equal(r.status, 1, r.stderr);
    assert.match(r.stderr, /the value of dup\.test-key\.json keys\[0\]\.seed appears in the record/);
    assert.ok(!(r.stdout + r.stderr).includes(first));
  });

  it('a dotted key and a nested path keep both seeds, whatever their labels', () => {
    const x = 'dotted-key-seed-3333cccc';
    const y = 'nested-path-seed-4444dddd';
    const f = join(TMP, 'dotted.test-key.json');
    writeFileSync(f, JSON.stringify({ 'a.b': { seed: x }, a: { b: { seed: y } } }));
    const secrets = secretsFromFile(f);
    assert.deepEqual([...secrets.values()].sort(), [x, y].sort());
    assert.deepEqual([...secrets.keys()], ['dotted.test-key.json <key 1>.seed', 'dotted.test-key.json a.b.seed']);
    for (const seed of [x, y]) {
      const leak = join(TMP, `dotted-${seed.slice(0, 6)}.jsonl`);
      writeFileSync(leak, `${rec(0, 'output', `seed ${seed}`)}\n`);
      const r = spawnSync(process.execPath, [SCRIPT, 'check', '--secret-file', f, leak], { encoding: 'utf8', env: { PATH: process.env.PATH } });
      assert.equal(r.status, 1, `${seed}: ${r.stderr}`);
    }
  });

  it('<key N> counts in JavaScript property order, not file order', () => {
    // "1" is integer-like: Object.keys puts it first, so the unusual key
    // that comes first in the file is <key 2>.
    const f = join(TMP, 'order.test-key.json');
    writeFileSync(f, '{"z-z":{"seed":"order-seed-5555eeee"},"1":0}');
    assert.deepEqual([...secretsFromFile(f).keys()], ['order.test-key.json <key 2>.seed']);
  });

  it('the same file name and key path from two secret files: both kept, the second as #2', () => {
    const a = join(TMP, 'same-a');
    const b = join(TMP, 'same-b');
    mkdirSync(a);
    mkdirSync(b);
    writeFileSync(join(a, 'k.test-key.json'), JSON.stringify({ keys: [{ seed: 'same-label-one-6666' }] }));
    writeFileSync(join(b, 'k.test-key.json'), JSON.stringify({ keys: [{ seed: 'same-label-two-7777' }] }));
    const merged = new Map();
    for (const d of [a, b]) mergeSecrets(merged, secretsFromFile(join(d, 'k.test-key.json')));
    assert.deepEqual([...merged], [
      ['k.test-key.json keys[0].seed', 'same-label-one-6666'],
      ['k.test-key.json keys[0].seed #2', 'same-label-two-7777'],
    ]);
  });

  it('--secret-file key names are not echoed: an unusual one is shown by its position', () => {
    const SECRET_KEY = 'dummy-key-name-secret-55';
    const seed = 'a1b2c3d4e5f6a7b8c9d0';
    const named = join(TMP, 'secret-key-names.json');
    writeFileSync(named, JSON.stringify({ keys: [{ plain_name: 1, [SECRET_KEY]: { seed } }] }));
    assert.deepEqual([...secretsFromFile(named).keys()], ['secret-key-names.json keys[0].<key 2>.seed']);
    const leak = join(TMP, 'key-name-leak.jsonl');
    writeFileSync(leak, `${rec(0, 'output', `seed ${seed}`)}\n`);
    const r = spawnSync(process.execPath, [SCRIPT, 'check', '--secret-file', named, leak], { encoding: 'utf8', env: { PATH: process.env.PATH } });
    assert.equal(r.status, 1);
    assert.match(r.stderr, /key-name-leak\.jsonl:1: the value of secret-key-names\.json keys\[0\]\.<key 2>\.seed appears in the record/);
    const short = join(TMP, 'secret-key-names-short.json');
    writeFileSync(short, JSON.stringify({ [SECRET_KEY]: { seed: 'abc' } }));
    const s2 = spawnSync(process.execPath, [SCRIPT, 'check', '--secret-file', short, SAMPLE], { encoding: 'utf8', env: { PATH: process.env.PATH } });
    assert.equal(s2.status, 2);
    assert.match(s2.stderr, /<key 1>\.seed is shorter than 8 characters/);
    const render = spawnSync(process.execPath, [join(HERE, 'render.mjs'), leak, '--out', join(TMP, 'key-name-out'), '--secret-file', named], { encoding: 'utf8', env: { PATH: process.env.PATH } });
    assert.equal(render.status, 1);
    for (const printed of [r.stdout + r.stderr, s2.stdout + s2.stderr, render.stdout + render.stderr]) {
      for (const needle of [SECRET_KEY, SECRET_KEY.slice(0, 12), seed]) assert.ok(!printed.includes(needle), `printed ${needle}:\n${printed}`);
    }
  });

  it('a --secret-file that is not JSON is not echoed', () => {
    const path = join(TMP, 'secret-not-json.json');
    writeFileSync(path, `{"seed": ${SECRET_ENV}}`);
    const r = spawnSync(process.execPath, [SCRIPT, 'check', '--secret-file', path, SAMPLE], { encoding: 'utf8', env: { PATH: process.env.PATH } });
    assert.equal(r.status, 2);
    assert.match(r.stderr, /not JSON at character 10/);
    assert.ok(!(r.stdout + r.stderr).includes(SECRET_ENV.slice(0, 8)));
  });
});

describe('CLI', () => {
  const write = (name, bytes) => {
    const path = join(TMP, name);
    writeFileSync(path, bytes);
    return path;
  };
  const cli = (args, env = {}) => spawnSync(process.execPath, [SCRIPT, ...args], { encoding: 'utf8', env: { PATH: process.env.PATH, ...env } });

  it('exits 0 on valid files and prints a summary', () => {
    const r = cli(['check', SAMPLE, write('ok.jsonl', file(BASE))]);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /2 file\(s\), 14 valid record\(s\), 0 file\(s\) with errors/);
  });

  it('exits 1 with file:line messages for each bad file', () => {
    const bad = write('bad.jsonl', file([BASE[0], rec(1, 'output', 'Bearer abc123')]));
    const bad2 = write('bad2.jsonl', file([rec(1, 'caption', 'x')]));
    const r = cli(['check', bad, SAMPLE, bad2]);
    assert.equal(r.status, 1);
    assert.ok(r.stderr.includes(`${bad}:2: Bearer credential in "text"`), r.stderr);
    assert.ok(r.stderr.includes(`${bad2}:1: "step" must be 0`), r.stderr);
    assert.match(r.stdout, /3 file\(s\), .* 2 file\(s\) with errors/);
  });

  it('exits 1 for an unreadable file', () => {
    const r = cli(['check', join(TMP, 'missing.jsonl')]);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /missing\.jsonl: cannot read: ENOENT/);
  });

  it('exits 2 when no file is given, so an empty glob cannot pass', () => {
    const r = cli(['check']);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /no transcript given/);
  });

  it('exits 2 for an unknown command or option', () => {
    assert.equal(cli(['lint', SAMPLE]).status, 2);
    assert.equal(cli(['check', '--allow-empty', SAMPLE]).status, 2);
  });

  it('--secret-env fails on the value, and refuses an unset, empty or short variable', () => {
    const leak = write('leak.jsonl', file([rec(0, 'output', 'password: hunter2-not-real')]));
    let r = cli(['check', '--secret-env', 'DEMO_PW', leak], { DEMO_PW: 'hunter2-not-real' });
    assert.equal(r.status, 1);
    assert.match(r.stderr, /leak\.jsonl:1: the value of DEMO_PW appears/);
    r = cli(['check', '--secret-env', 'DEMO_PW', SAMPLE], { DEMO_PW: 'hunter2-not-real' });
    assert.equal(r.status, 0, r.stderr);
    for (const env of [{}, { DEMO_PW: '' }, { DEMO_PW: 'short' }]) {
      r = cli(['check', '--secret-env', 'DEMO_PW', SAMPLE], env);
      assert.equal(r.status, 2, JSON.stringify(env));
      assert.match(r.stderr, /--secret-env DEMO_PW/);
    }
    assert.equal(cli(['check', SAMPLE, '--secret-env']).status, 2);
  });

  it('--secret-file refuses the committed seeds, and exits 2 on an unusable file', () => {
    const leak = write('seed.jsonl', file([rec(0, 'output', `seed: ${KEYS[1].seed}`)]));
    let r = cli(['check', '--secret-file', KEY_FILE, leak]);
    assert.equal(r.status, 1);
    assert.ok(r.stderr.includes(`${leak}:1: the value of recovery.test-key.json keys[1].seed appears in the record`), r.stderr);
    r = cli(['check', '--secret-file', KEY_FILE, SAMPLE]);
    assert.equal(r.status, 0, r.stderr);
    r = cli(['check', '--secret-file', join(TMP, 'missing.json'), SAMPLE]);
    assert.equal(r.status, 2);
    assert.equal(cli(['check', SAMPLE, '--secret-file']).status, 2);
  });

  it('main() is callable in process with injected output', () => {
    const out = [];
    const err = [];
    assert.equal(main(['check', SAMPLE], { out: (s) => out.push(s), error: (s) => err.push(s) }), 0);
    assert.deepEqual(err, []);
    assert.equal(out.length, 1);
  });
});

// Invisible format characters and line/paragraph separators: refused in
// transcript text with the control message (none is stripped). Each is
// [character, its U+ code].
const hexOf = (c) => c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0');
const INVISIBLE = [0x00ad, 0x061c, 0x180e, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0x2028, 0x2029, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xfeff].map((cp) => [String.fromCodePoint(cp), hexOf(String.fromCodePoint(cp))]);
// The blanks the Bearer rules take as separators (BLANK in transcript.mjs),
// as an independent list: SP, HT, NBSP, U+1680, U+2000 to U+200A, U+202F,
// U+205F, U+3000. HT is also a control character, so a transcript refuses
// it anyway; VISIBLE_BLANKS are the others but SP.
const BLANK_CPS = [0x20, 0x09, 0xa0, 0x1680, ...Array.from({ length: 11 }, (_, i) => 0x2000 + i), 0x202f, 0x205f, 0x3000];
const VISIBLE_BLANKS = BLANK_CPS.filter((cp) => cp !== 0x20 && cp !== 0x09).map((cp) => [String.fromCodePoint(cp), hexOf(String.fromCodePoint(cp))]);
// The \s members that are no longer Bearer separators.
const DROPPED_FROM_S = [0x0b, 0x0c, 0x0d, 0x2028, 0x2029, 0xfeff].map((cp) => [String.fromCodePoint(cp), hexOf(String.fromCodePoint(cp))]);
const controlMessage = (code) => new RegExp(`^control or bidirectional character U\\+${code} in "text"$`);
// Every BMP code point but the surrogates, as a one-character string.
const BMP = Array.from({ length: 0x10000 }, (_, cp) => cp).filter((cp) => cp < 0xd800 || cp > 0xdfff);
// Asserts that a list of mismatching code points is empty, printing only
// its length and first entries: a deepEqual diff of a list of thousands
// (a mutant that breaks a whole class) can exhaust the heap.
const assertNone = (list) => assert.ok(list.length === 0, `${list.length} mismatches, first: ${list.slice(0, 20).join(' ')}`);

describe('invisible characters (refused, never stripped)', () => {
  it('refuses each one in plain text of every type, with its code', () => {
    for (const [ch, code] of INVISIBLE) {
      rejects(rec(2, 'output', `a${ch}b`), controlMessage(code));
      rejects(rec(0, 'caption', `a${ch}b`), controlMessage(code), 0);
      rejects(rec(1, 'command', `a${ch}b`), controlMessage(code), 1);
      rejects(rec(3, 'note', `a${ch}b`), controlMessage(code), 3);
      rejects(rec(2, 'output', `${ch}`), controlMessage(code));
    }
  });

  it('refuses each one inside a JWT-shaped token, before its first dot (where it would break the JWT rule)', () => {
    for (const [ch, code] of INVISIBLE) {
      const split = `eyJhbGci${ch}OiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl`;
      rejects(rec(2, 'output', split), controlMessage(code));
      rejects(rec(2, 'output', `token: ${split} end`), controlMessage(code));
    }
  });

  it('refuses each one in a Bearer context: inside a token, after <redacted>, as the gap after Bearer and around Authorization:', () => {
    for (const [ch, code] of INVISIBLE) {
      for (const text of [
        `Bearer abc${ch}123`,
        `Bearer${ch}abc123`,
        `Bearer ${ch}abc123`,
        `Bearer${ch}tokens are shown`,
        `Authorization: Bearer <redacted>${ch}`,
        `Authorization: Bearer <redacted>${ch}abc`,
        `Authorization: Bearer${ch}<redacted>`,
        `Authorization:${ch}Bearer <redacted>`,
        `Authorization${ch}: Bearer <redacted>`,
        `{"authorization":${ch}"Bearer <redacted>"}`,
      ]) {
        rejects(rec(2, 'output', text), controlMessage(code));
      }
    }
  });

  it('refuses a zero width joiner in an emoji sequence too (an accepted cost)', () => {
    rejects(rec(2, 'output', 'dev: \u{1f469}\u200d\u{1f4bb}'), controlMessage('200D'));
  });

  it('refuses U+FEFF inside the text (the leading byte order mark has its own message)', () => {
    rejects(rec(2, 'output', 'a\ufeffb'), controlMessage('FEFF'));
    assert.ok(check(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), file(BASE)])).errors.some((e) => /byte order mark/.test(e.message)));
  });

  // The refused class, as an oracle written apart from transcript.mjs: C0
  // but LF, DEL and C1, every Cf (format), Default_Ignorable_Code_Point and
  // Cs (surrogate) code point, the line and paragraph separators U+2028 and
  // U+2029, and U+2800 (Braille pattern blank). Every plane, U+0000 to
  // U+10FFFF; a surrogate (U+D800 to U+DFFF) is tested as a lone one.
  const PROPS = /^[\p{Cf}\p{Default_Ignorable_Code_Point}\p{Cs}]$/u;
  const refusedCp = (cp) => (cp < 0x20 && cp !== 0x0a) || (cp >= 0x7f && cp <= 0x9f) || cp === 0x2028 || cp === 0x2029 || cp === 0x2800 || cp === 0xfffc || cp === 0x1d159 || PROPS.test(String.fromCodePoint(cp));
  const ALL = Array.from({ length: 0x110000 }, (_, cp) => cp);
  const REFUSED = ALL.filter(refusedCp);
  const hex = (cp) => cp.toString(16).toUpperCase().padStart(4, '0');

  it('the oracle covers the characters listed by name, and U+2800, U+3164, U+FFA0, variation selectors and tag characters', () => {
    for (const cp of [0x00ad, 0x034f, 0x061c, 0x115f, 0x1160, 0x180e, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0x2028, 0x2029, 0x202a, 0x202e, 0x2060, 0x2064, 0x2066, 0x2069, 0x2800, 0xfffc, 0x1d159, 0x3164, 0xfe00, 0xfe0f, 0xfeff, 0xffa0, 0xd800, 0xdfff, 0xe0001, 0xe0020, 0xe007f, 0xe0100]) {
      assert.ok(refusedCp(cp), hex(cp));
    }
    for (const cp of [0x0a, 0x20, 0xa0, 0x3000, 0x41, 0xe9, 0x1f600, 0x1f469, 0x10000, 0x10ffff]) assert.ok(!refusedCp(cp), hex(cp));
  });

  it('refuses every code point of the class, on every plane, with its full code point (one record each)', () => {
    const records = REFUSED.map((cp, step) => rec(step, 'caption', `x${String.fromCodePoint(cp)}x`));
    const { errors } = check(file(records));
    const byLine = new Map();
    for (const e of errors) if (/^control or bidirectional character /.test(e.message)) byLine.set(e.line, e.message);
    const wrong = REFUSED.filter((cp, i) => byLine.get(i + 1) !== `control or bidirectional character U+${hex(cp)} in "text"`).map(hex);
    assertNone(wrong);
  });

  it('refuses nothing else, on every plane (100 code points per record)', () => {
    const others = ALL.filter((cp) => cp !== 0x0a && !refusedCp(cp));
    const PER_RECORD = 100;
    const PER_FILE = 2000;
    let refused = 0;
    for (let f = 0; f < others.length; f += PER_RECORD * PER_FILE) {
      const records = [];
      for (let i = f; i < Math.min(f + PER_RECORD * PER_FILE, others.length); i += PER_RECORD) {
        records.push(rec(records.length, 'caption', String.fromCodePoint(...others.slice(i, i + PER_RECORD))));
      }
      refused += check(file(records)).errors.filter((e) => /^control or bidirectional character /.test(e.message)).length;
    }
    assert.equal(refused, 0);
  });

  it('escapes exactly the class (and LF) in printed names, on every plane, as the full code point', () => {
    const wrong = [];
    for (const cp of ALL) {
      const ch = String.fromCodePoint(cp);
      const expected = refusedCp(cp) || cp === 0x0a ? `x<U+${hex(cp)}>x` : `x${ch}x`;
      if (printableName(`x${ch}x`) !== expected) wrong.push(hex(cp));
    }
    assertNone(wrong);
  });

  it('a lone surrogate, written as a JSON escape, is refused by its code point; a pair is one astral code point', () => {
    const BS = String.fromCharCode(92);
    for (const [escape, code] of [['ud800', 'D800'], ['udbff', 'DBFF'], ['udc00', 'DC00'], ['udfff', 'DFFF']]) {
      const line = `{"step":2,"type":"output","text":"a${BS}${escape}b"}`;
      assert.equal(line, rec(2, 'output', `a${String.fromCharCode(parseInt(escape.slice(1), 16))}b`), 'JSON.stringify writes the escape');
      rejects(line, new RegExp(`^control or bidirectional character U\\+${code} in "text"$`));
    }
    // A high surrogate then a low one is a pair: U+E0001, not two surrogates.
    rejects(rec(2, 'output', `a${String.fromCodePoint(0xe0001)}b`), /^control or bidirectional character U\+E0001 in "text"$/);
    accepts(rec(2, 'output', `a${String.fromCodePoint(0x1f600)}b`));
  });
});

describe('Bearer blanks (BLANK, not \\s)', () => {
  it('takes each visible blank after Bearer as a space: a token after it is refused', () => {
    for (const [b, code] of VISIBLE_BLANKS) {
      for (const text of [`Bearer${b}abc123`, `bearer${b}${b}abcdefghijklmnopqrstuvwxyz`, `Authorization: Bearer${b}abc`, `Authorization: Bearer${b}${b}abc`]) {
        assert.equal(hasBearerCredential(text), true, `${code}: ${JSON.stringify(text)}`);
        rejects(rec(2, 'output', text), /^Bearer credential in "text"$/);
      }
      // Prose and <redacted> after it pass, as with a space.
      for (const text of [`Bearer${b}tokens are shown as their type.`, `Authorization: Bearer${b}<redacted>`, `WWW-Authenticate: Bearer${b}realm="skyoauth"`]) {
        assert.equal(hasBearerCredential(text), false, `${code}: ${JSON.stringify(text)}`);
        accepts(rec(2, 'output', text));
      }
    }
  });

  it('takes each visible blank around the Authorization colon or equals sign as a space', () => {
    for (const [b, code] of VISIBLE_BLANKS) {
      for (const text of [`Authorization:${b}Bearer abc`, `Authorization${b}:${b}Bearer abc`, `authorization${b}=${b}'Bearer abc'`, `{"authorization":${b}"Bearer abc"}`]) {
        assert.equal(hasBearerCredential(text), true, `${code}: ${JSON.stringify(text)}`);
        rejects(rec(2, 'output', text), /^Bearer credential in "text"$/);
      }
      for (const text of [`Authorization:${b}Bearer <redacted>`, `Authorization${b}:${b}Bearer${b}<redacted>`, `{"authorization":${b}"Bearer <redacted>"}`]) {
        assert.equal(hasBearerCredential(text), false, `${code}: ${JSON.stringify(text)}`);
        accepts(rec(2, 'output', text));
      }
    }
  });

  it('ends an Authorization value at each blank, as at a space: <redacted>, a blank, then a token passes', () => {
    for (const cp of BLANK_CPS) {
      const b = String.fromCodePoint(cp);
      assert.equal(hasBearerCredential(`Authorization: Bearer <redacted>${b}abc`), false, hexOf(b));
      assert.equal(hasBearerCredential(`{"authorization": "Bearer <redacted>"${b}x}`), false, hexOf(b));
    }
    for (const [b] of VISIBLE_BLANKS) accepts(rec(2, 'output', `Authorization: Bearer <redacted>${b}abc`));
  });

  it('no longer takes VT, FF, CR, U+2028, U+2029 or U+FEFF as a separator: a transcript refuses each as a control, and the Bearer rules see them as part of the value', () => {
    for (const [ch, code] of DROPPED_FROM_S) {
      // The Authorization value runs on through it (it ended there before):
      // <redacted> then the character is not exactly <redacted>.
      assert.equal(hasBearerCredential(`Authorization: Bearer <redacted>${ch}abc`), true, code);
      assert.equal(hasBearerCredential(`Authorization: Bearer <redacted>${ch}`), true, code);
      // It is no gap after Bearer or around the colon.
      assert.equal(hasBearerCredential(`Bearer${ch}abc123`), false, code);
      assert.equal(hasBearerCredential(`Authorization:${ch}Bearer abc`), false, code);
      // A transcript refuses it before any Bearer rule matters.
      for (const text of [`Authorization: Bearer <redacted>${ch}abc`, `Bearer${ch}abc123`, `Authorization:${ch}Bearer <redacted>`]) {
        rejects(rec(2, 'output', text), controlMessage(code));
      }
    }
    // LF still ends the value (a record's line break).
    assert.equal(hasBearerCredential('Authorization: Bearer <redacted>\nabc'), false);
  });

  it('uses exactly BLANK as the gap after Bearer, around the colon and as the value terminator (all of the BMP)', () => {
    const blank = new Set(BLANK_CPS);
    const word = (cp) => /\w/.test(String.fromCodePoint(cp));
    const mismatches = (predicate, expected) => BMP.filter((cp) => predicate(String.fromCodePoint(cp)) !== expected(cp)).map((cp) => cp.toString(16));
    // The general rule: Bearer, blanks, token.
    assertNone(mismatches((c) => hasBearerCredential(`Bearer${c}abc123`), (cp) => blank.has(cp)));
    // The gap after Bearer in a field: <redacted> after a blank passes; a
    // word character makes another word (no field, no general match).
    assertNone(mismatches((c) => !hasBearerCredential(`Authorization: Bearer${c}<redacted>`), (cp) => blank.has(cp) || word(cp)));
    // After the colon (a quote may open the value there).
    assertNone(mismatches((c) => hasBearerCredential(`Authorization:${c}Bearer x`), (cp) => blank.has(cp) || cp === 0x22 || cp === 0x27));
    // Before the colon (also a backslash, of a JSON-escaped key's quote).
    assertNone(mismatches((c) => hasBearerCredential(`Authorization${c}:Bearer x`), (cp) => blank.has(cp) || cp === 0x22 || cp === 0x27 || cp === 0x5c));
    // The value terminator: blanks, LF, quotes, comma, semicolon.
    assertNone(mismatches((c) => !hasBearerCredential(`Authorization: Bearer <redacted>${c}abc`), (cp) => blank.has(cp) || [0x0a, 0x22, 0x27, 0x2c, 0x3b].includes(cp)));
  });
});

describe('paths in validation messages are printable', () => {
  // Built from code points, so this file holds no invisible character.
  const ZWSP = String.fromCodePoint(0x200b);
  const LSEP = String.fromCodePoint(0x2028);
  const raw = (s) => s.includes(ZWSP) || s.includes(LSEP);
  const dir = join(TMP, `pz${ZWSP}w${LSEP}x`);
  mkdirSync(dir);
  const bad = join(dir, 'bad.jsonl');
  writeFileSync(bad, file([rec(0, 'output', 'Bearer abc123')]));
  const shown = `${join(TMP, 'pz<U+200B>w<U+2028>x')}/bad.jsonl`;

  it('recordsFromBytes and readTranscript label their messages with printableName', () => {
    assert.throws(() => recordsFromBytes(readFileSync(bad), bad), (e) => e.message === `${shown}:1: Bearer credential in "text"`);
    assert.throws(() => readTranscript(bad), (e) => e.message === `${shown}:1: Bearer credential in "text"` && !raw(e.message));
  });

  it('check prints the path escaped, for an invalid and a missing file', () => {
    const r = spawnSync(process.execPath, [SCRIPT, 'check', bad, join(dir, 'missing.jsonl')], { encoding: 'utf8', env: { PATH: process.env.PATH } });
    assert.equal(r.status, 1);
    assert.ok(r.stderr.includes(`${shown}:1: Bearer credential in "text"\n`), r.stderr);
    assert.ok(r.stderr.includes(`${join(TMP, 'pz<U+200B>w<U+2028>x')}/missing.jsonl: cannot read: ENOENT\n`), r.stderr);
    assert.ok(!raw(r.stdout + r.stderr));
  });

  it('check-milestone prints the directory escaped', () => {
    const parent = join(TMP, `mz${ZWSP}w${LSEP}x`);
    const m1a = join(parent, 'm1a');
    mkdirSync(m1a, { recursive: true });
    for (const f of ['milestone.json', 'm1a-1.jsonl', 'm1a-2.jsonl']) writeFileSync(join(m1a, f), readFileSync(join(HERE, 'sample', 'm1a', f)));
    writeFileSync(join(m1a, 'm1a-2.jsonl'), file([rec(0, 'chapter', 'M1a-2: SAMPLE'), rec(1, 'output', 'Bearer abc123')]));
    const r = spawnSync(process.execPath, [SCRIPT, 'check-milestone', m1a], { encoding: 'utf8', env: { PATH: process.env.PATH } });
    assert.equal(r.status, 1);
    assert.ok(r.stderr.includes(`${join(TMP, 'mz<U+200B>w<U+2028>x')}/m1a/m1a-2.jsonl:2: Bearer credential in "text"\n`), r.stderr);
    assert.ok(!raw(r.stdout + r.stderr));
  });
});

describe('Bearer auth-params: any blank before the =', () => {
  // Each blank of BLANK_CHARS between a recognized auth-param name and its
  // = (one or two of them) passes as a space does. HT is also refused as a
  // control in a transcript, so only the function is checked for it.
  it('passes each recognized name followed by each blank, then =', () => {
    for (const cp of BLANK_CPS) {
      const b = String.fromCodePoint(cp);
      for (const name of BEARER_AUTH_PARAMS) {
        for (const text of [`WWW-Authenticate: Bearer ${name}${b}="v"`, `Bearer ${name}${b}${b}= "v"`, `Bearer${b}${name}${b}=v`]) {
          assert.equal(hasBearerCredential(text), false, `${hexOf(b)}: ${JSON.stringify(text)}`);
          if (cp !== 0x09) accepts(rec(2, 'output', text));
        }
      }
    }
  });

  it('still refuses a token or an unknown name followed by a blank and =', () => {
    for (const cp of BLANK_CPS) {
      const b = String.fromCodePoint(cp);
      for (const text of [`Bearer abc123${b}="v"`, `Bearer access_token${b}=abc`, `Bearer dGhpc2lzYXNlY3JldHRva2Vu${b}=x`]) {
        assert.equal(hasBearerCredential(text), true, `${hexOf(b)}: ${JSON.stringify(text)}`);
      }
    }
  });

  it('takes as a blank before = exactly BLANK_CHARS (all of the BMP)', () => {
    const blank = new Set(BLANK_CPS);
    // error_description holds an underscore, so it is a credential unless
    // it is read as an auth-param.
    const passes = BMP.filter((cp) => !hasBearerCredential(`Bearer error_description${String.fromCodePoint(cp)}="v"`));
    assertNone(passes.filter((cp) => !blank.has(cp)).map((cp) => cp.toString(16)));
    assertNone([...blank].filter((cp) => !passes.includes(cp)).map((cp) => cp.toString(16)));
  });
});

describe('refused characters: accepted costs and Bearer positions', () => {
  const cps = (...list) => String.fromCodePoint(...list);
  const control = (code) => new RegExp(`^control or bidirectional character U\\+${code} in "text"$`);

  it('refuses an emoji with variation selector 16, and a subdivision flag (tag characters)', () => {
    // Red heart: U+2764 U+FE0F. Flag of England: U+1F3F4, the tags
    // g b e n g (U+E0067 U+E0062 U+E0065 U+E006E U+E0067), cancel tag U+E007F.
    rejects(rec(2, 'output', `love ${cps(0x2764, 0xfe0f)}`), control('FE0F'));
    rejects(rec(2, 'output', `flag ${cps(0x1f3f4, 0xe0067, 0xe0062, 0xe0065, 0xe006e, 0xe0067, 0xe007f)}`), control('E0067'));
    // The same pictographs without the selector or the tags pass.
    accepts(rec(2, 'output', `love ${cps(0x2764)} flag ${cps(0x1f3f4)}`));
  });

  it('refuses ZWNJ and ZWJ in non-English text, and RLM and LRM', () => {
    // Persian "mi-khaham" with ZWNJ; Malayalam chillu with ZWJ; Hebrew with RLM; LRM.
    rejects(rec(2, 'output', cps(0x645, 0x6cc, 0x200c, 0x62e, 0x648, 0x627, 0x647, 0x645)), control('200C'));
    rejects(rec(2, 'output', cps(0xd28, 0xd4d, 0x200d)), control('200D'));
    rejects(rec(2, 'output', `${cps(0x5e9, 0x5dc, 0x5d5, 0x5dd)}${cps(0x200f)} 1`), control('200F'));
    rejects(rec(2, 'output', `a${cps(0x200e)}b`), control('200E'));
  });

  it('refuses U+2800, U+FFA0 and U+3164 after Bearer and in the Authorization positions (as control characters)', () => {
    for (const [cp, code] of [[0x2800, '2800'], [0xfffc, 'FFFC'], [0x1d159, '1D159'], [0xffa0, 'FFA0'], [0x3164, '3164'], [0x115f, '115F']]) {
      const ch = cps(cp);
      for (const text of [
        `Bearer${ch}abc123`,
        `Bearer${ch}tokens are shown`,
        `Bearer ${ch}abc123`,
        `Authorization: Bearer${ch}<redacted>`,
        `Authorization:${ch}Bearer <redacted>`,
        `Authorization${ch}: Bearer <redacted>`,
        `Authorization: Bearer <redacted>${ch}abc`,
        `WWW-Authenticate: Bearer realm${ch}="x"`,
      ]) {
        rejects(rec(2, 'output', text), control(code));
      }
      // Not a blank: no Bearer rule reads it as a gap.
      assert.equal(hasBearerCredential(`Bearer${ch}abc123`), false, code);
    }
  });
});

describe('a repeated Bearer word does not hide the token', () => {
  it('finds the token after `Bearer Bearer`', () => {
    for (const text of ['Bearer Bearer abc123def456', 'bearer Bearer abc123', 'Bearer Bearer Bearer abc123', 'x Bearer Bearer dGhpc2lz=']) {
      assert.equal(hasBearerCredential(text), true, text);
    }
    assert.equal(hasBearerCredential('Bearer Bearer tokens are shown'), false);
  });
});

describe('the Bearer value drops its trailing . and - in linear time', () => {
  it('drops every trailing . and -, and nothing else, before the length rule', () => {
    // 15 characters after the trim: not a credential; 16 or more: one.
    for (const text of ['Bearer abcdefghijklmno.', 'Bearer abcdefghijklmno-', 'Bearer abcdefghijklmn.-.', 'Bearer abc.-.def.', 'Bearer ...']) {
      assert.equal(hasBearerCredential(text), false, text);
    }
    for (const text of ['Bearer abcdefghijklmnop.', 'Bearer abcdefghijklmn.-.x', 'Bearer a.b.c.d.e.f.g.h.i.', 'Bearer abc1.']) {
      assert.equal(hasBearerCredential(text), true, text);
    }
  });

  it('checks a 159 KB transcript of dot runs in well under a second (the old trailing-punctuation regex was quadratic: about 8 s)', () => {
    // A Bearer word, then ten output records of dots: the run window joins
    // them into one Bearer value of about 159 000 dots that ends in `a`.
    const lines = [rec(0, 'output', `Bearer ${'.'.repeat(15900)}`)];
    for (let i = 1; i < 10; i++) lines.push(rec(i, 'output', '.'.repeat(15900) + (i === 9 ? 'a' : '')));
    const bytes = file(lines);
    assert.ok(bytes.length > 155_000, String(bytes.length));
    const started = performance.now();
    const { errors } = check(bytes);
    const elapsed = performance.now() - started;
    assert.ok(errors.some((e) => /Bearer credential/.test(e.message)), JSON.stringify(errors.map((e) => e.message)));
    assert.ok(elapsed < 1000, `${elapsed.toFixed(0)} ms`);
  });
});

describe('recordsFromBytes names a secret-matching path by its place', () => {
  it('`{ secrets, argument: 2 }` labels a path that holds a configured value `<argument 3>`', () => {
    const value = 'records-secret-not-real-5';
    const secrets = new Map([['DEMO_SECRET', value]]);
    const path = join(TMP, `${value}.jsonl`);
    const bytes = file([rec(0, 'output', 'Bearer abc123')]);
    assert.throws(
      () => recordsFromBytes(bytes, path, { secrets, argument: 2 }),
      (e) => e.message === '<argument 3>:1: Bearer credential in "text"' && !e.message.includes(value),
    );
    // The default place is the first; a path matching nothing is printed.
    assert.throws(() => recordsFromBytes(bytes, path, { secrets }), (e) => e.message === '<argument 1>:1: Bearer credential in "text"');
    assert.throws(() => recordsFromBytes(bytes, path, { argument: 2 }), (e) => e.message === `${path}:1: Bearer credential in "text"`);
  });
});

// The boundary cases shared with the Rust mirror of these checks
// (tests/demo/redaction.rs, which runs the same file): both must give the
// verdicts the file states.
describe('agreement with the Rust mirror (tests/demo/agreement.v1.json)', () => {
  const AGREEMENT = JSON.parse(readFileSync(join(HERE, '..', '..', 'tests', 'demo', 'agreement.v1.json'), 'utf8'));
  const expand = (parts) => parts.map((p) => (typeof p === 'string' ? p : p.repeat.repeat(p.times))).join('');

  for (const c of AGREEMENT.transcripts) {
    it(c.name, () => {
      let options;
      if (c.secret_file) {
        const path = join(TMP, c.secret_file.name);
        writeFileSync(path, c.secret_file.content);
        options = { secrets: secretsFromFile(path) };
      }
      const { errors } = check(file(c.lines.map(expand)), options);
      assert.equal(errors.length, c.refused.length, JSON.stringify(errors));
      for (const want of c.refused) {
        assert.ok(
          errors.some((e) => e.line === want.line && e.message.includes(want.rule)),
          `expected "${want.rule}" on line ${want.line}, got ${JSON.stringify(errors)}`,
        );
      }
    });
  }

  it('a repeated key of a secret file: the earlier value is refused (Node keeps both values)', () => {
    const d = AGREEMENT.duplicate_secret_file;
    const path = join(TMP, d.name);
    writeFileSync(path, d.content);
    const secrets = secretsFromFile(path);
    assert.ok([...secrets.values()].includes(d.earlier_value));
    const { errors } = check(file([rec(0, 'chapter', 'M1a-99: agreement'), rec(1, 'output', `seed ${d.earlier_value}`)]), { secrets });
    assert.ok(errors.some((e) => e.line === 2 && /the value of dup\.test-key\.json keys\[0\]\.seed/.test(e.message)), JSON.stringify(errors));
  });
});
