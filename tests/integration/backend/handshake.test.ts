import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { connect as tlsConnect } from "node:tls";

import { offeredGroups, selectedGroup } from "./handshake.ts";

// The first bytes a real client sends; the listener never answers.
async function clientHello(ecdhCurve: string): Promise<Buffer> {
  const received: Buffer[] = [];
  const listener = createServer((socket) => {
    socket.once("data", (chunk: Buffer) => {
      received.push(chunk);
      socket.destroy();
    });
  });
  listener.listen(0, "127.0.0.1");
  await once(listener, "listening");
  const tls = tlsConnect({
    host: "127.0.0.1",
    port: (listener.address() as AddressInfo).port,
    ecdhCurve,
  });
  // The listener hangs up, so the connection fails; only its end matters.
  tls.on("error", () => {});
  await new Promise((resolve) => tls.on("close", resolve));
  listener.close();
  return Buffer.concat(received);
}

test("the offered groups are read in order and incomplete input is refused", async () => {
  const client = await clientHello("secp384r1:x25519");
  assert.deepEqual(offeredGroups(client), ["secp384r1", "x25519"]);
  assert.equal(offeredGroups(client.subarray(0, 40)), undefined);
  assert.equal(selectedGroup(client), undefined);
});

test("nothing is read from bytes that are not a handshake", () => {
  const request = Buffer.from("PRI * HTTP/2.0\r\n\r\n");
  assert.equal(offeredGroups(request), undefined);
  assert.equal(selectedGroup(request), undefined);
});

// A ServerHello needs a certificate to be produced, so this one is built by
// hand (RFC 8446 section 4.1.3), split across two records.
test("the selected group is read from a ServerHello", () => {
  const share = Buffer.from([0x00, 0x33, 0x00, 0x04, 0x11, 0xec, 0x00, 0x00]);
  const body = Buffer.concat([
    Buffer.from([0x03, 0x03]),
    Buffer.alloc(32),
    Buffer.from([0x00, 0x13, 0x02, 0x00]),
    Buffer.from([0x00, share.length]),
    share,
  ]);
  const message = Buffer.concat([Buffer.from([0x02, 0x00, 0x00, body.length]), body]);
  const record = (part: Buffer) =>
    Buffer.concat([Buffer.from([0x16, 0x03, 0x03, 0x00, part.length]), part]);
  const bytes = Buffer.concat([record(message.subarray(0, 10)), record(message.subarray(10))]);
  assert.equal(selectedGroup(bytes), "X25519MLKEM768");
  assert.equal(selectedGroup(bytes.subarray(0, 20)), undefined);
});
