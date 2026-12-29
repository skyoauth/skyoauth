// The test-only reference ConnectRPC backend of the envoy-k3s environment
// (docs/testing/conformance-layout.md section 5, Q2): one unary method
// behind a tap that keeps the bytes the gateway sent, as they arrived. Never
// a release artifact. Run by Node's type stripping, without a build.
//
// :8080  the backend, as the gateway reaches it (HTTP/1.1)
// :8081  the same over cleartext HTTP/2, for gRPC
// :8082  GET /streams: a JSON array with one string per connection to :8080 or :8081,
//        each character one byte received (latin1)

import { createServer as createHttpServer } from "node:http";
import { createServer as createHttp2Server } from "node:http2";
import { connect, createServer as createTcpServer } from "node:net";
import type { AddressInfo, Server } from "node:net";

import { create, createFileRegistry } from "@bufbuild/protobuf";
import {
  FieldDescriptorProto_Label,
  FieldDescriptorProto_Type,
  FileDescriptorProtoSchema,
} from "@bufbuild/protobuf/wkt";
import { connectNodeAdapter } from "@connectrpc/connect-node";

import { Streams } from "./streams.ts";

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

const handler = connectNodeAdapter({
  routes: (router) => {
    router.service(echo, {
      echo: (request: { message?: string }) => ({ message: request.message }),
    });
  },
});

// A test reads the streams right after its request.
const streams = new Streams();

/** `server` behind a tap on `port` that keeps what each connection sent. */
function serve(server: Server, port: number): void {
  server.listen(0, "127.0.0.1", () => {
    const address = server.address() as AddressInfo;
    createTcpServer((gateway) => {
      const received = streams.open();
      const upstream = connect(address.port, "127.0.0.1");
      gateway.on("data", (chunk: Buffer) => streams.receive(received, chunk));
      gateway.on("error", () => upstream.destroy());
      upstream.on("error", () => gateway.destroy());
      gateway.pipe(upstream).pipe(gateway);
    }).listen(port);
  });
}

serve(createHttpServer(handler), 8080);
serve(createHttp2Server(handler), 8081);

createHttpServer((request, response) => {
  if (request.method !== "GET" || request.url !== "/streams") {
    response.writeHead(404, { "content-length": 0 }).end();
    return;
  }
  const body = Buffer.from(JSON.stringify(streams.latin1()));
  response
    .writeHead(200, { "content-type": "application/json", "content-length": body.length })
    .end(body);
}).listen(8082);
