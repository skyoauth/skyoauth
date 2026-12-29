// Reads the two plaintext messages that name a TLS handshake's key exchange:
// the groups the ClientHello offers and the group the ServerHello selects.

const HANDSHAKE_RECORD = 22;
const CLIENT_HELLO = 1;
const SERVER_HELLO = 2;
const SUPPORTED_GROUPS = 10;
const KEY_SHARE = 51;

/** IANA TLS supported group names; others are shown as hex. */
const GROUPS = new Map([
  [0x0017, "secp256r1"],
  [0x0018, "secp384r1"],
  [0x0019, "secp521r1"],
  [0x001d, "x25519"],
  [0x001e, "x448"],
  [0x11eb, "SecP256r1MLKEM768"],
  [0x11ec, "X25519MLKEM768"],
  [0x11ed, "SecP384r1MLKEM1024"],
]);

const name = (group: number) => GROUPS.get(group) ?? `0x${group.toString(16).padStart(4, "0")}`;

/**
 * The first handshake message in `bytes` (one direction of a connection, from
 * its start), or undefined while it is incomplete or if it is not one.
 */
function firstMessage(bytes: Buffer): { type: number; body: Buffer } | undefined {
  const parts: Buffer[] = [];
  let at = 0;
  while (at + 5 <= bytes.length && bytes[at] === HANDSHAKE_RECORD) {
    const end = at + 5 + bytes.readUInt16BE(at + 3);
    if (end > bytes.length) break;
    parts.push(bytes.subarray(at + 5, end));
    at = end;
    const message = Buffer.concat(parts);
    if (message.length >= 4) {
      const length = message.readUIntBE(1, 3);
      if (message.length >= 4 + length) {
        return { type: message[0]!, body: message.subarray(4, 4 + length) };
      }
    }
  }
  return undefined;
}

/** The extensions that start at `at` of a hello's body, by their type. */
function extensions(body: Buffer, at: number): Map<number, Buffer> {
  const found = new Map<number, Buffer>();
  const end = at + 2 + body.readUInt16BE(at);
  for (let next = at + 2; next + 4 <= end; ) {
    const length = body.readUInt16BE(next + 2);
    found.set(body.readUInt16BE(next), body.subarray(next + 4, next + 4 + length));
    next += 4 + length;
  }
  return found;
}

/** The groups a ClientHello offers, in its order of preference. */
export function offeredGroups(fromClient: Buffer): string[] | undefined {
  const message = firstMessage(fromClient);
  if (message?.type !== CLIENT_HELLO) return undefined;
  const { body } = message;
  let at = 34; // version, random
  at += 1 + body[at]!; // session id
  at += 2 + body.readUInt16BE(at); // cipher suites
  at += 1 + body[at]!; // compression methods
  const list = extensions(body, at).get(SUPPORTED_GROUPS);
  if (list === undefined) return [];
  const groups: string[] = [];
  for (let next = 2; next + 2 <= list.length; next += 2) {
    groups.push(name(list.readUInt16BE(next)));
  }
  return groups;
}

/** The group a ServerHello (or HelloRetryRequest) selects. */
export function selectedGroup(fromServer: Buffer): string | undefined {
  const message = firstMessage(fromServer);
  if (message?.type !== SERVER_HELLO) return undefined;
  const { body } = message;
  let at = 34; // version, random
  at += 1 + body[at]!; // session id
  at += 3; // cipher suite, compression method
  const share = extensions(body, at).get(KEY_SHARE);
  return share === undefined ? undefined : name(share.readUInt16BE(0));
}
