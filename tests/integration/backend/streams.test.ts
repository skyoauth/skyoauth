import assert from "node:assert/strict";
import { test } from "node:test";

import { Streams } from "./streams.ts";

const bytes = (text: string) => Buffer.from(text, "latin1");

test("a connection reused after eviction is captured again", () => {
  const streams = new Streams(2);
  const first = streams.open();
  streams.receive(first, bytes("one"));
  streams.open();
  streams.open();
  assert.deepEqual(streams.latin1(), ["", ""]);
  streams.receive(first, bytes("two"));
  assert.deepEqual(streams.latin1(), ["", "onetwo"]);
});

test("the least recently active connection is dropped, not the oldest", () => {
  const streams = new Streams(2);
  const first = streams.open();
  const second = streams.open();
  streams.receive(second, bytes("second"));
  streams.receive(first, bytes("first"));
  streams.open();
  assert.deepEqual(streams.latin1(), ["first", ""]);
});

test("the start of a long connection is dropped", () => {
  const streams = new Streams(2, 5);
  const stream = streams.open();
  streams.receive(stream, bytes("abc"));
  streams.receive(stream, bytes("de"));
  streams.receive(stream, bytes("f"));
  assert.deepEqual(streams.latin1(), ["def"]);
});
