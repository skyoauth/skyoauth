// The test-only reference ConnectRPC backend of the envoy-k3s environment
// (docs/testing/conformance-layout.md section 5, Q2): one unary method
// behind a tap that keeps the bytes the gateway sent, as they arrived. Never
// a release artifact. Run by Node's type stripping, without a build.
//
// :8080  the backend, as the gateway reaches it (HTTP/1.1)
// :8082  GET /streams: a JSON array with one string per connection to :8080,
//        each character one byte received (latin1)

import { createServer as createHttpServer } from "node:http";
import { connect, createServer as createTcpServer } from "node:net";
import type { AddressInfo } from "node:net";

import { create, createFileRegistry } from "@bufbuild/protobuf";
import {
  FieldDescriptorProto_Label,
  FieldDescriptorProto_Type,
  FileDescriptorProtoSchema,
} from "@bufbuild/protobuf/wkt";
import { connectNodeAdapter } from "@connectrpc/connect-node";

// skyoauth.test.v1.EchoService, described here so that nothing is generated.
const text = {
  name: "message",
  jsonName: "message",
  number: 1,
  label: FieldDescriptorProto_Label.OPTIONAL,
  type: FieldDescriptorProto_Type.STRING,
};
const registry = createFileRegistry(
  create(FileDescriptorProtoSchema, {
    name: "skyoauth/test/v1/echo.proto",
    package: "skyoauth.test.v1",
    syntax: "proto3",
    messageType: [
      { name: "EchoRequest", field: [text] },
      { name: "EchoResponse", field: [text] },
    ],
    service: [
      {
        name: "EchoService",
        method: [
          {
            name: "Echo",
            inputType: ".skyoauth.test.v1.EchoRequest",
            outputType: ".skyoauth.test.v1.EchoResponse",
          },
        ],
      },
    ],
  }),
  () => undefined,
);
const echo = registry.getService("skyoauth.test.v1.EchoService");
if (echo === undefined) throw new Error("the echo service is not described");

const backend = createHttpServer(
  connectNodeAdapter({
    routes: (router) => {
      router.service(echo, {
        echo: (request: { message?: string }) => ({ message: request.message }),
      });
    },
  }),
);

// Every connection's bytes, oldest first. A test reads them right after its
// request, so old connections and the start of a long one can be dropped.
const streams: Buffer[][] = [];
const KEPT_STREAMS = 256;
const KEPT_BYTES = 1 << 20;

backend.listen(0, "127.0.0.1", () => {
  const { port } = backend.address() as AddressInfo;
  createTcpServer((gateway) => {
    const received: Buffer[] = [];
    let bytes = 0;
    streams.push(received);
    if (streams.length > KEPT_STREAMS) streams.shift();
    const upstream = connect(port, "127.0.0.1");
    gateway.on("data", (chunk: Buffer) => {
      received.push(chunk);
      bytes += chunk.length;
      while (bytes > KEPT_BYTES) bytes -= received.shift()!.length;
    });
    gateway.on("error", () => upstream.destroy());
    upstream.on("error", () => gateway.destroy());
    gateway.pipe(upstream).pipe(gateway);
  }).listen(8080);
});

createHttpServer((request, response) => {
  if (request.method !== "GET" || request.url !== "/streams") {
    response.writeHead(404, { "content-length": 0 }).end();
    return;
  }
  const body = Buffer.from(
    JSON.stringify(streams.map((s) => Buffer.concat(s).toString("latin1"))),
  );
  response
    .writeHead(200, { "content-type": "application/json", "content-length": body.length })
    .end(body);
}).listen(8082);
