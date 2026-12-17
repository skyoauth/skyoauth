#!/usr/bin/env python3
# Makes the ML-DSA entries of the TLS test fixtures for
# scripts/ci/gen-tls-fixtures.mjs (docs/testing/conformance-layout.md §1.3,
# "TLS test certificates"): the openssl 3.0 command line tool of the
# generator's host and of CI can neither make nor verify ML-DSA keys and
# signatures, so this step does it with the Python `cryptography` library.
#
# Requirement, GENERATOR-only: python3 and exactly
#
#     cryptography==50.0.1
#
# CI never runs or installs this script or its requirement: CI reads only
# the committed tests/conformance/fixtures/_tls/tls.test-key.json (the
# source of truth) and scripts/ci/check-tls-fixtures.mjs checks the ML-DSA
# entries there by structure. Only a person regenerating the fixtures needs
# the requirement; gen-tls-fixtures.mjs fails with a clear message without
# it, and never skips these entries.
#
#   python3 scripts/ci/gen-tls-mldsa.py --check   # the requirement only
#   python3 scripts/ci/gen-tls-mldsa.py < request.json > result.json
#
# The request (JSON on stdin), written by gen-tls-fixtures.mjs:
#   { "issuers": { NAME: { "key": PATH, "certificate": PATH } },
#     "entries": [ { "name", "role" ("ca" | "server" | "client"), "cn",
#                    "serial" (hexadecimal), "not_before", "not_after"
#                    (ISO 8601, Z), "key_algorithm" ("ML-DSA-44",
#                    "ML-DSA-65", "ML-DSA-87" or "Ed25519"), "issuer" (a
#                    name of `issuers`, an earlier CA entry, or its own
#                    name for a self-signed CA), "pathlen" (a CA),
#                    "san" (["DNS:..", "IP:.."] or null), "eku"
#                    (["serverAuth"] or ["clientAuth"], or null) } ] }
# `issuers` are the openssl-made CAs (PKCS#8 key and certificate PEM files
# from the generator's temporary directory).
#
# The result (JSON on stdout): { "cryptography": VERSION, "entries": {
# NAME: { "certificate": PEM, "private_key": PEM } } }, no private key for a
# CA (no CA private key is kept). Private keys are PKCS#8 PEM, unencrypted,
# as this library writes them (an ML-DSA key in its 32-byte seed form).
#
# Each certificate has the extension profile of the openssl-made ones, in
# the same order: basicConstraints (critical; CA:TRUE with the pathlen, or
# CA:FALSE), keyUsage (critical; keyCertSign and cRLSign, or
# digitalSignature), extendedKeyUsage and subjectAltName where the entry
# names them, subjectKeyIdentifier (SHA-1 of the public key, RFC 5280
# method 1, like openssl's `hash`) and authorityKeyIdentifier (the issuer's
# key identifier only, like openssl's `keyid:always`); version 3; the
# subject and issuer a single UTF8String CN (the issuer name copied from the
# issuer certificate); UTCTime through 2049, GeneralizedTime from 2050
# (RFC 5280, done by the library). An ECDSA issuer signs with SHA-256 (the
# generator's `default_md`), an ML-DSA or Ed25519 one with no digest.
#
# Before it answers, it checks each certificate it made: the signature
# against its issuer (verify_directly_issued_by), the private key against
# the certificate's public key, and serial, names, window and extensions
# read back from the PEM. Any failure exits non-zero with a message on
# stderr: 2 for a bad request, 3 for a missing or other requirement, 1 for
# a certificate that fails its own check.

import datetime
import ipaddress
import json
import sys

REQUIRED = '50.0.1'


def fail(code, message):
    sys.stderr.write(f'gen-tls-mldsa: {message}\n')
    sys.exit(code)


try:
    import cryptography
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID, NameOID
except ImportError as e:
    fail(3, f'needs python3 with cryptography=={REQUIRED} (its ML-DSA module included), a generator-only requirement: {e}')

if cryptography.__version__ != REQUIRED:
    fail(3, f'needs cryptography=={REQUIRED} (pinned, generator-only), found {cryptography.__version__}')

KEYGEN = {
    'ML-DSA-44': mldsa.MLDSA44PrivateKey.generate,
    'ML-DSA-65': mldsa.MLDSA65PrivateKey.generate,
    'ML-DSA-87': mldsa.MLDSA87PrivateKey.generate,
    'Ed25519': ed25519.Ed25519PrivateKey.generate,
}
EKU = {'serverAuth': ExtendedKeyUsageOID.SERVER_AUTH, 'clientAuth': ExtendedKeyUsageOID.CLIENT_AUTH}
ENTRY_KEYS = {'name', 'role', 'cn', 'serial', 'not_before', 'not_after', 'key_algorithm', 'issuer', 'pathlen', 'san', 'eku'}


class BadRequest(Exception):
    pass


def instant(text):
    if not isinstance(text, str) or not text.endswith('Z'):
        raise BadRequest(f'not an ISO 8601 UTC time ending in Z: {text!r}')
    try:
        return datetime.datetime.fromisoformat(text[:-1] + '+00:00')
    except ValueError:
        raise BadRequest(f'not an ISO 8601 UTC time: {text!r}')


def general_name(text):
    if text.startswith('DNS:'):
        return x509.DNSName(text[4:])
    if text.startswith('IP:'):
        return x509.IPAddress(ipaddress.ip_address(text[3:]))
    raise BadRequest(f'a SAN must start with DNS: or IP:, got {text!r}')


def signing_digest(key):
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return hashes.SHA256()
    if isinstance(key, (mldsa.MLDSA44PrivateKey, mldsa.MLDSA65PrivateKey, mldsa.MLDSA87PrivateKey, ed25519.Ed25519PrivateKey)):
        return None
    raise BadRequest(f'an issuer key of type {type(key).__name__} is not supported')


def spki(public_key):
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def read_issuer(name, paths):
    try:
        with open(paths['key'], 'rb') as f:
            key = serialization.load_pem_private_key(f.read(), password=None)
        with open(paths['certificate'], 'rb') as f:
            cert = x509.load_pem_x509_certificate(f.read())
    except (KeyError, TypeError, OSError, ValueError) as e:
        raise BadRequest(f'issuer {name}: cannot read its key and certificate: {e}')
    if spki(key.public_key()) != spki(cert.public_key()):
        raise BadRequest(f'issuer {name}: the key does not match the certificate')
    return key, cert


def make(entry, issuers):
    if not isinstance(entry, dict) or set(entry) != ENTRY_KEYS:
        raise BadRequest(f'an entry must be an object with exactly the members {sorted(ENTRY_KEYS)}: {entry!r}')
    name = entry['name']
    role = entry['role']
    if role not in ('ca', 'server', 'client'):
        raise BadRequest(f'{name}: role must be ca, server or client')
    if entry['key_algorithm'] not in KEYGEN:
        raise BadRequest(f'{name}: key_algorithm must be one of {sorted(KEYGEN)}')
    try:
        serial = int(entry['serial'], 16)
    except (TypeError, ValueError):
        raise BadRequest(f'{name}: serial must be a hexadecimal string')
    key = KEYGEN[entry['key_algorithm']]()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, entry['cn'])])
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    if entry['issuer'] == name:
        if role != 'ca':
            raise BadRequest(f'{name}: only a CA is self-signed')
        issuer_key, issuer_cert, issuer_name, issuer_ski = key, None, subject, ski
    elif entry['issuer'] in issuers:
        issuer_key, issuer_cert = issuers[entry['issuer']]
        issuer_name = issuer_cert.subject
        issuer_ski = issuer_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    else:
        raise BadRequest(f'{name}: issuer {entry["issuer"]!r} is neither an issuer of the request nor an earlier CA entry')

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(instant(entry['not_before']))
        .not_valid_after(instant(entry['not_after']))
    )
    if role == 'ca':
        if entry['pathlen'] not in (0, 1) or entry['eku'] is not None or entry['san'] is not None:
            raise BadRequest(f'{name}: a CA has pathlen 0 or 1 and no EKU or SAN')
        builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=entry['pathlen']), critical=True)
        builder = builder.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
    else:
        if entry['pathlen'] is not None or not entry['eku'] or any(u not in EKU for u in entry['eku']):
            raise BadRequest(f'{name}: a leaf has no pathlen and an EKU of serverAuth or clientAuth')
        builder = builder.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        builder = builder.add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        builder = builder.add_extension(x509.ExtendedKeyUsage([EKU[u] for u in entry['eku']]), critical=False)
        if entry['san'] is not None:
            builder = builder.add_extension(x509.SubjectAlternativeName([general_name(s) for s in entry['san']]), critical=False)
    builder = builder.add_extension(ski, critical=False)
    builder = builder.add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(issuer_ski), critical=False)
    cert = builder.sign(issuer_key, signing_digest(issuer_key))
    pem = cert.public_bytes(serialization.Encoding.PEM)
    check(entry, key, x509.load_pem_x509_certificate(pem), issuer_cert)
    private_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return key, cert, pem.decode('ascii'), private_pem.decode('ascii')


class Failed(Exception):
    pass


def check(entry, key, cert, issuer_cert):
    name = entry['name']

    def need(ok, what):
        if not ok:
            raise Failed(f'{name}: {what}')

    try:
        cert.verify_directly_issued_by(issuer_cert if issuer_cert is not None else cert)
    except Exception as e:  # InvalidSignature, ValueError, TypeError
        raise Failed(f'{name}: the signature does not verify against its issuer: {e!r}')
    need(spki(key.public_key()) == spki(cert.public_key()), 'the private key does not match the certificate')
    need(cert.version == x509.Version.v3, 'not version 3')
    need(cert.serial_number == int(entry['serial'], 16), 'wrong serial')
    need(cert.subject.rfc4514_string() == f'CN={entry["cn"]}', 'wrong subject')
    need(cert.not_valid_before_utc == instant(entry['not_before']) and cert.not_valid_after_utc == instant(entry['not_after']), 'wrong window')
    exts = cert.extensions
    bc = exts.get_extension_for_class(x509.BasicConstraints)
    need(bc.critical and bc.value.ca == (entry['role'] == 'ca') and bc.value.path_length == entry['pathlen'], 'wrong basic constraints')
    need(exts.get_extension_for_class(x509.KeyUsage).critical, 'key usage not critical')
    need(cert.issuer == (issuer_cert if issuer_cert is not None else cert).subject, 'the issuer name is not the issuer certificate\'s subject')
    want = [ExtensionOID.BASIC_CONSTRAINTS, ExtensionOID.KEY_USAGE]
    want += [] if entry['role'] == 'ca' else [ExtensionOID.EXTENDED_KEY_USAGE]
    want += [] if entry['san'] is None else [ExtensionOID.SUBJECT_ALTERNATIVE_NAME]
    want += [ExtensionOID.SUBJECT_KEY_IDENTIFIER, ExtensionOID.AUTHORITY_KEY_IDENTIFIER]
    need([e.oid for e in exts] == want, f'extensions {[e.oid.dotted_string for e in exts]}, wanted {[o.dotted_string for o in want]}')


def main(argv):
    if argv == ['--check']:
        print(f'gen-tls-mldsa: cryptography {cryptography.__version__}')
        return 0
    if argv:
        fail(2, f'usage: gen-tls-mldsa.py [--check] < request.json (unknown argument {argv[0]!r})')
    try:
        request = json.load(sys.stdin)
    except ValueError as e:
        fail(2, f'the request on stdin is not JSON: {e}')
    try:
        if not isinstance(request, dict) or set(request) != {'issuers', 'entries'} or not isinstance(request['issuers'], dict) or not isinstance(request['entries'], list) or not request['entries']:
            raise BadRequest('the request must be an object with exactly the members issuers (an object) and entries (a non-empty list)')
        issuers = {name: read_issuer(name, paths) for name, paths in request['issuers'].items()}
        out = {}
        for entry in request['entries']:
            key, cert, pem, private_pem = make(entry, issuers)
            if entry['name'] in out or entry['name'] in issuers:
                raise BadRequest(f'{entry["name"]}: a name appears twice')
            if entry['role'] == 'ca':
                issuers[entry['name']] = (key, cert)
                out[entry['name']] = {'certificate': pem}
            else:
                out[entry['name']] = {'certificate': pem, 'private_key': private_pem}
    except BadRequest as e:
        fail(2, f'bad request: {e}')
    except Failed as e:
        fail(1, f'a certificate fails its own check: {e}')
    json.dump({'cryptography': cryptography.__version__, 'entries': out}, sys.stdout)
    sys.stdout.write('\n')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
