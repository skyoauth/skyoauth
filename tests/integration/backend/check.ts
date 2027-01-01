// A stand-in for SkyOAuth's Check (envoy.service.auth.v3.Authorization), for
// testing how a gateway calls an external authorization service. It decides
// nothing about identity: a request header picks its answer. The service is
// not under test, so no conformance scenario rests on it. Never a release
// artifact. Run by Node's type stripping, without a build.
//
// :9001  Check over mTLS, trusting the gateway's client CA
// :9002  Check over mTLS, trusting another CA, so the gateway's certificate
//        is refused
// :9003  Check over mTLS as :9001, with a P-256 server key
// :8082  GET /checks: the requests the ports above were asked about, each with
//        the key exchange of its connection to :9001, and `waited` once a late
//        answer's delay has passed
//        GET /ca: the CA of the server certificates, which clients of the
//        gateway's HTTPS listeners verify with

import { readFileSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { createSecureServer } from "node:http2";
import { connect, createServer as createTcpServer } from "node:net";
import type { AddressInfo } from "node:net";
import type { TLSSocket } from "node:tls";

import { create, createFileRegistry } from "@bufbuild/protobuf";
import {
  FieldDescriptorProto_Label as Label,
  FieldDescriptorProto_Type as Type,
  FileDescriptorProtoSchema,
} from "@bufbuild/protobuf/wkt";
import { Code, ConnectError } from "@connectrpc/connect";
import type { HandlerContext } from "@connectrpc/connect";
import { connectNodeAdapter } from "@connectrpc/connect-node";

import { offeredGroups, selectedGroup } from "./handshake.ts";

/** The answer a request asks for in this header; without it, allow. */
const ANSWER_HEADER = "x-check-standin";
/** The header only the auth service may set, as the contracts name it. */
const ASSERTION_HEADER = "x-skyoauth-assertion";
const OVERWRITE_IF_EXISTS_OR_ADD = 2;
/** Longer than the gateway's 5000 ms limit on one call. */
const SLEEP_MILLISECONDS = 7000;
const KEPT = 256;

// The part of the protocol the stand-in reads and writes, with the field
// numbers of envoy/service/auth/v3, described here so nothing is generated.
type Field = [name: string, number: number, type: Type | string, repeated?: boolean];
const camel = (name: string) => name.replace(/_(.)/g, (_, c: string) => c.toUpperCase());
function message(name: string, fields: Field[], extra: object = {}) {
  return {
    name,
    field: fields.map(([field, number, type, repeated]) => ({
      name: field,
      jsonName: camel(field),
      number,
      label: repeated ? Label.REPEATED : Label.OPTIONAL,
      ...(typeof type === "string" ? { type: Type.MESSAGE, typeName: type } : { type }),
    })),
    ...extra,
  };
}
const PACKAGE = ".envoy.service.auth.v3";
const descriptor = create(FileDescriptorProtoSchema, {
  name: "envoy/service/auth/v3/standin.proto",
  package: PACKAGE.slice(1),
  syntax: "proto3",
  messageType: [
    message("Peer", [["certificate", 5, Type.STRING]]),
    message(
      "HttpRequest",
      [
        ["method", 2, Type.STRING],
        ["headers", 3, `${PACKAGE}.HttpRequest.HeadersEntry`, true],
        ["path", 4, Type.STRING],
        ["host", 5, Type.STRING],
        ["scheme", 6, Type.STRING],
        ["protocol", 10, Type.STRING],
      ],
      {
        nestedType: [
          message(
            "HeadersEntry",
            [
              ["key", 1, Type.STRING],
              ["value", 2, Type.STRING],
            ],
            { options: { mapEntry: true } },
          ),
        ],
      },
    ),
    message("Request", [["http", 2, `${PACKAGE}.HttpRequest`]]),
    message("AttributeContext", [
      ["source", 1, `${PACKAGE}.Peer`],
      ["request", 4, `${PACKAGE}.Request`],
    ]),
    message("CheckRequest", [["attributes", 1, `${PACKAGE}.AttributeContext`]]),
    message("Status", [["code", 1, Type.INT32]]),
    // envoy.type.v3.HttpStatus: its enum's values are the status codes.
    message("HttpStatus", [["code", 1, Type.INT32]]),
    message("DeniedHttpResponse", [
      ["status", 1, `${PACKAGE}.HttpStatus`],
      ["body", 3, Type.STRING],
    ]),
    message("HeaderValue", [
      ["key", 1, Type.STRING],
      ["value", 2, Type.STRING],
    ]),
    // append_action is an enum, which travels as an integer.
    message("HeaderValueOption", [
      ["header", 1, `${PACKAGE}.HeaderValue`],
      ["append_action", 3, Type.INT32],
    ]),
    message("OkHttpResponse", [
      ["headers", 2, `${PACKAGE}.HeaderValueOption`, true],
      ["headers_to_remove", 5, Type.STRING, true],
    ]),
    message(
      "CheckResponse",
      [
        ["status", 1, `${PACKAGE}.Status`],
        ["denied_response", 2, `${PACKAGE}.DeniedHttpResponse`],
        ["ok_response", 3, `${PACKAGE}.OkHttpResponse`],
      ],
      { oneofDecl: [{ name: "http_response" }] },
    ),
  ],
  service: [
    {
      name: "Authorization",
      method: [
        {
          name: "Check",
          inputType: `${PACKAGE}.CheckRequest`,
          outputType: `${PACKAGE}.CheckResponse`,
        },
      ],
    },
  ],
});
for (const field of descriptor.messageType.find((m) => m.name === "CheckResponse")!.field) {
  if (field.name !== "status") field.oneofIndex = 0;
}
const authorization = createFileRegistry(descriptor, () => undefined).getService(
  "envoy.service.auth.v3.Authorization",
);
if (authorization === undefined) throw new Error("the service is not described");

interface CheckRequest {
  attributes?: {
    source?: { certificate: string };
    request?: {
      http?: {
        method: string;
        headers: Record<string, string>;
        path: string;
        host: string;
        scheme: string;
        protocol: string;
      };
    };
  };
}

const checks: object[] = [];
type Handshake = { offered?: string[]; selected?: string };
// By the port the tap reaches the server from, which names its connection.
const handshakes = new Map<number, Handshake>();
function keep<T>(list: T[], item: T): void {
  list.push(item);
  if (list.length > KEPT) list.shift();
}

/** Set by the server from the connection's client certificate. */
const CLIENT_HEADER = "x-standin-client";
/** Set by the server from the connection's peer port. */
const PORT_HEADER = "x-standin-port";

function allowed(value: object): object {
  return { status: { code: 0 }, httpResponse: { case: "okResponse", value } };
}

async function check(request: CheckRequest, context: HandlerContext): Promise<object> {
  const http = request.attributes?.request?.http;
  const asked = {
    ...http,
    client: context.requestHeader.get(CLIENT_HEADER),
    handshake: handshakes.get(Number(context.requestHeader.get(PORT_HEADER))),
    waited: false,
  };
  keep(checks, asked);
  switch (http?.headers[ANSWER_HEADER]) {
    case "deny":
      return {
        status: { code: 7 },
        httpResponse: {
          case: "deniedResponse",
          value: { status: { code: 403 }, body: "standin-denied" },
        },
      };
    case "sleep":
      await new Promise((resolve) => setTimeout(resolve, SLEEP_MILLISECONDS));
      asked.waited = true;
      break;
    case "malformed":
      return {};
    case "error":
      throw new ConnectError("standin-error", Code.Unavailable);
    case "assert":
      return allowed({
        headers: [
          {
            header: { key: ASSERTION_HEADER, value: "standin-assertion" },
            appendAction: OVERWRITE_IF_EXISTS_OR_ADD,
          },
        ],
      });
    case "strip":
      return allowed({ headersToRemove: [ASSERTION_HEADER] });
  }
  return allowed({});
}

const handler = connectNodeAdapter({
  routes: (router) => {
    router.service(authorization, { check });
  },
});

const CERTS = process.env.CHECK_CERTS ?? "/certs";
const certificate = (name: string) => readFileSync(`${CERTS}/${name}`);

/** Check over mTLS with client certificates of `clientCa` only. */
function server(clientCa: string, name = "tls") {
  return createSecureServer(
    {
      cert: certificate(`${name}.crt`),
      key: certificate(`${name}.key`),
      ca: certificate(clientCa),
      requestCert: true,
      rejectUnauthorized: true,
    },
    (request, response) => {
      const peer = (request.socket as TLSSocket).getPeerCertificate();
      // The handler sees headers only: what it needs of the connection rides in
      // two, set here over whatever the caller sent.
      request.headers[CLIENT_HEADER] = String(peer.subject?.CN);
      request.headers[PORT_HEADER] = String(request.socket.remotePort);
      handler(request, response);
    },
  );
}

// :9001 is a tap in front of the server, so that the two hellos can be read.
const trusted = server("client-ca.crt");
trusted.listen(9000, "127.0.0.1", () => {
  const { port } = trusted.address() as AddressInfo;
  createTcpServer((gateway) => {
    const handshake: Handshake = {};
    let fromClient = Buffer.alloc(0);
    let fromServer = Buffer.alloc(0);
    const upstream = connect(port, "127.0.0.1", () => {
      const from = upstream.localPort!;
      handshakes.set(from, handshake);
      upstream.on("close", () => handshakes.delete(from));
    });
    gateway.on("data", (chunk: Buffer) => {
      if (handshake.offered !== undefined) return;
      fromClient = Buffer.concat([fromClient, chunk]).subarray(0, 1 << 16);
      handshake.offered = offeredGroups(fromClient);
    });
    upstream.on("data", (chunk: Buffer) => {
      if (handshake.selected !== undefined) return;
      fromServer = Buffer.concat([fromServer, chunk]).subarray(0, 1 << 16);
      handshake.selected = selectedGroup(fromServer);
      if (handshake.selected !== undefined) console.log("handshake", JSON.stringify(handshake));
    });
    gateway.on("error", () => upstream.destroy());
    upstream.on("error", () => gateway.destroy());
    gateway.pipe(upstream).pipe(gateway);
  }).listen(9001);
});

server("other-client-ca.crt").listen(9002);
server("client-ca.crt", "p256").listen(9003);

createHttpServer((request, response) => {
  if (request.url === "/ca") return void response.end(certificate("server-ca.crt"));
  if (request.url !== "/checks") return void response.writeHead(404).end();
  response.writeHead(200, { "content-type": "application/json" });
  response.end(JSON.stringify(checks));
}).listen(8082);
