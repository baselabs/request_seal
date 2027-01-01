import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer, request, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createRequire } from "node:module";
import { inspect } from "node:util";
import { Custody, Message, Policy, ok, ruleId, sign, withDeadline, type Context, type Result } from "../src/index.ts";
import {
  captureRequest, PathScope, requestScope, scopeRequest, verification, verifyRequest, type PathScopeOptions,
} from "../src/adapters/node-http/index.ts";
import { nodeAdapterTest } from "./support/node-adapter-test.ts";

const test = nodeAdapterTest(import.meta.url);
const route = "/tenants/acme";
const template = "/tenants/:tenant/*";
const defaultOptions: PathScopeOptions = { template, tenant: "tenant", principalTenant: () => ok("acme") };
const json = [["Content-Type", "application/json"]] as const;
const form = [["Content-Type", "application/x-www-form-urlencoded"]] as const;

function value<T>(result: Result<T>): T {
  assert.ok(result.ok, JSON.stringify(result));
  return result.value;
}

function refusal(result: Result<unknown>, reason: string) {
  assert.ok(!result.ok);
  const { error } = result;
  assert.ok(error.kind === "adapter");
  assert.equal(error.adapter, "node-http");
  assert.equal(error.stage, "scope");
  assert.equal(error.reason, reason);
  assert.equal(error.attempt, 0);
  assert.equal(error.source, null);
  assert.equal(error.retryable, false);
  return error;
}

function unbound(req: IncomingMessage) {
  const result = requestScope(req);
  assert.ok(!result.ok);
  assert.equal(ruleId(result.error), "core/binding.scope_unbound");
  assert.ok(result.error.kind === "core");
  assert.equal(result.error.detail, null);
}

type Wire = Readonly<{
  target?: string;
  body?: string | Uint8Array;
  fields?: readonly (readonly [string, string])[];
  coverage?: string;
  absolute?: boolean;
  sendTarget?: string;
  verification?: "skip" | "reject";
}>;
type Handler = (req: IncomingMessage) => void | Promise<void>;
type Listen = (handler: (req: IncomingMessage, res: ServerResponse) => void) => Server;

async function exchange(
  checks: (send: (wire: Wire, handler: Handler) => Promise<void>) => Promise<void>,
  listen: Listen = handler => createServer(handler),
) {
  const signer = value(await Custody.generate("ed25519"));
  const key = value(await signer.publicKey());
  let handler: Handler | undefined;
  let problem: unknown;
  const server = listen((req, res) => {
    void Promise.resolve().then(() => handler!(req)).then(
      () => res.writeHead(204).end(),
      error => { problem = error; res.writeHead(500).end(); },
    );
  });
  try {
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const address = server.address();
    assert.ok(address && typeof address === "object");
    const origin = "http://127.0.0.1:" + address.port;
    await checks(async (wire, check) => {
      const body = wire.body ?? "";
      const method = body.length > 0 ? "POST" : "GET";
      const components = wire.coverage ??
        (method === "POST" ? '("@method" "@path" "content-digest")' : '("@method" "@path")');
      const policy = value(Policy.create({
        algorithms: ["ed25519"], components, keyResolver: () => ok({ algorithm: "ed25519", key }),
        freshness: "not_evaluated", replay: "not_required",
        content: method === "POST" ? { kind: "content", algorithms: ["sha-256"], section: "headers" } : "not_required",
      }));
      const target = wire.target ?? route;
      let message = value(await Message.request(method, origin + target, wire.fields ?? [], body));
      if (wire.absolute) {
        message = value(Message.create({ ...message, rawTarget: origin + target, targetForm: "absolute" }));
      }
      const signed = value(await sign(message, {
        label: "sig", components, algorithm: "ed25519", expiresIn: 60,
        ...(method === "POST" ? { digest: ["sha-256"] } : {}),
      }, signer));
      problem = undefined;
      handler = async req => {
        const capture = await captureRequest(req);
        if (wire.sendTarget !== undefined) {
          // This variant sends bytes that the capture boundary itself must refuse.
          assert.ok(!capture.ok);
          assert.equal(capture.error.reason, "invalid_request");
        } else {
          value(capture);
          if (wire.verification === "reject") {
            const rejected = await verifyRequest(req, policy, { label: "missing" });
            assert.ok(!rejected.ok);
            assert.equal(rejected.error.reason, "request_rejected");
            assert.equal(verification(req), rejected);
          } else if (wire.verification !== "skip") {
            const verified = value(await verifyRequest(req, policy, { label: "sig" }));
            assert.equal(value(verification(req)), verified.verification);
            assert.equal(verified.message.rawTarget, signed.rawTarget);
          }
        }
        await check(req);
      };
      const bytes = signed.body.bytes!;
      const headers = [
        "Host", "127.0.0.1:" + address.port,
        ...signed.fields.flatMap(field => [field.name, Buffer.from(field.value).toString("latin1")]),
        ...(method === "POST" ? ["Content-Length", String(bytes.length)] : []),
      ];
      const status = await new Promise<number | undefined>((resolve, reject) => {
        const outgoing = request({
          hostname: "127.0.0.1", port: address.port, path: wire.sendTarget ?? signed.rawTarget!, method,
          headers, agent: false, setHost: false,
        }, response => {
          response.on("error", reject);
          response.resume();
          response.on("end", () => resolve(response.statusCode));
        });
        outgoing.on("error", reject);
        outgoing.end(bytes);
      });
      if (problem !== undefined) throw problem;
      assert.equal(status, 204);
    });
  } finally {
    server.closeAllConnections();
    await new Promise<void>(resolve => server.close(() => resolve()));
    value(await signer.release());
  }
}

test("PathScope compiles bounded templates, validators, and selector lists", () => {
  const scope = value(PathScope.create({
    ...defaultOptions, refuseNames: ["é".repeat(128)], refuseHeaders: ["x-org"], lookupTimeoutMs: 30_000,
  }));
  assert.ok(Object.isFrozen(scope));
  assert.deepEqual(JSON.parse(JSON.stringify(scope)), { validator: "token" });
  assert.doesNotMatch(inspect(scope), /tenant|acme|x-org/);
  value(PathScope.create({ ...defaultOptions, template: "/:tenant", lookupTimeoutMs: 1 }));
  let reads = 0;
  for (const bad of [
    { template: "/:tenant/:tenant" }, { template: "/*/:tenant" }, { template: "/:other" },
    { template: "/:Tenant", tenant: "Tenant" }, { template: "/:t" + "a".repeat(32) },
    { template: "/:tenant/.." }, { template: "/:tenant/%2e" }, { template: "/:tenant/" + "a".repeat(129) },
    { template: "/:tenant" + "/a".repeat(64) }, { template: "/:tenant" + ("/" + "a".repeat(128)).repeat(16) },
    { tenant: "other" }, { principalTenant: null }, { validator: "slug" }, { lookupTimeoutMs: 0 },
    { lookupTimeoutMs: 30_001 }, { lookupTimeoutMs: 1.5 }, { refuseNames: [""] },
    { refuseNames: ["é".repeat(129)] }, { refuseNames: Array.from({ length: 65 }, () => "x") },
    { refuseHeaders: ["X-Tenant"] }, { refuseHeaders: ["x bad"] }, { onReject: () => {} },
    { get refuseNames() { reads++; return []; } },
  ]) {
    // Preserve the accessor while changing the options object.
    const input = Object.defineProperties({ ...defaultOptions }, Object.getOwnPropertyDescriptors(bad));
    refusal(PathScope.create(input), "invalid_options");
  }
  assert.equal(reads, 0);
});

test("signed paths bind once and the accessor returns the current result", async () => {
  const scope = value(PathScope.create({
    template: "/tenants/:tenant/:collection", tenant: "tenant",
    principalTenant: (principal, context) => {
      assert.equal(principal, "unattributed");
      assert.ok(!context.signal.aborted);
      return ok("acme");
    },
  }));
  await exchange(async send => {
    await send({ target: route + "/orders" }, async req => {
      unbound(req);
      const first = await scopeRequest(req, scope);
      const binding = value(first);
      assert.equal(requestScope(req), first);
      assert.equal(binding.tenant, "acme");
      assert.deepEqual({ ...binding.captures }, { tenant: "acme", collection: "orders" });
      assert.ok(Object.isFrozen(binding));
      assert.ok(Object.isFrozen(binding.captures));
      assert.doesNotMatch(JSON.stringify(binding) + inspect(binding), /tenant|acme|orders/);
      assert.doesNotMatch(JSON.stringify(binding.captures) + inspect(binding.captures), /tenant|acme|orders/);
      const second = await scopeRequest(req, scope);
      const error = refusal(second, "already_scoped");
      assert.equal(requestScope(req), second);
      assert.doesNotMatch(JSON.stringify(error) + inspect(error), /tenant|acme|orders|principal/);
    });

    await send({}, async req => {
      const first = await scopeRequest(req, { ...scope });
      refusal(first, "invalid_options");
      assert.equal(requestScope(req), first);
      refusal(await scopeRequest(req, scope), "already_scoped");
    });
    await send({}, async req => {
      refusal(await scopeRequest(req, scope, { context: {} } as never), "invalid_options");
    });
  });
});

test("scope refuses missing verification and insufficient path coverage", async () => {
  const scope = value(PathScope.create(defaultOptions));
  await exchange(async send => {
    for (const coverage of ['("@method")', '("@target-uri")']) {
      await send({ coverage }, async req => {
        const first = await scopeRequest(req, scope);
        refusal(first, "path_not_covered");
        assert.equal(requestScope(req), first);
      });
    }
    for (const verification of ["skip", "reject"] as const) {
      await send({ verification }, async req => {
        refusal(await scopeRequest(req, scope), "unverified");
        refusal(await scopeRequest(req, scope), "already_scoped");
      });
    }
    await send({ sendTarget: route + "?tenant[]=acme" }, async req => {
      unbound(req);
      const first = await scopeRequest(req, scope);
      refusal(first, "unverified");
      assert.equal(requestScope(req), first);
      refusal(await scopeRequest(req, scope), "already_scoped");
    });
  });
});

test("scope uses literal path segments before matching or looking up a principal", async () => {
  let lookups = 0;
  const scope = value(PathScope.create({
    ...defaultOptions, principalTenant: () => { lookups++; return ok("acme"); },
  }));
  const uuid = "a1a4a110-60db-47d3-a0ba-506c1387dc29";
  const uuidScope = value(PathScope.create({ ...defaultOptions, validator: "uuid", principalTenant: () => ok(uuid) }));
  await exchange(async send => {
    for (const path of [
      "/tenants//acme", route + "/", route + "/..", route + "/%2e", route + "/%2E%2e",
      "/tenants/ac%2Fme", "/tenants/%252F", "/tenants/%00", route + "/%5C", "/tenants/%61cme",
      route + "/" + "a".repeat(129),
    ]) {
      await send({ target: path }, async req => {
        // The captured path's ambiguity wins even if the live path also changed.
        req.url = "/elsewhere";
        refusal(await scopeRequest(req, scope), "ambiguous_path");
      });
    }
    await send({ absolute: true }, async req => { refusal(await scopeRequest(req, scope), "path_rewritten"); });
    for (const [target, reason] of [
      ["/groups/acme", "template_mismatch"], ["/tenants/ac.me", "invalid_scope"],
      ["/tenants/Acme/items", "invalid_scope"],
    ] as const) {
      await send({ target }, async req => { refusal(await scopeRequest(req, scope), reason); });
    }
    await send({}, async req => {
      req.url = "/tenants/other";
      req.headers["x-tenant"] = "other";
      refusal(await scopeRequest(req, scope), "path_rewritten");
    });
    assert.equal(lookups, 0);
    await send({ target: "/tenants/" + uuid }, async req => { assert.equal(value(await scopeRequest(req, uuidScope)).tenant, uuid); });
    await send({ target: "/tenants/" + uuid.toUpperCase() }, async req => {
      refusal(await scopeRequest(req, uuidScope), "invalid_scope");
    });
  });
});

test("a real Express mount preserves the full path and detects a changed route or query", async () => {
  const require = createRequire(new URL("../interop/adapters/package.json", import.meta.url));
  const express = require("express");
  const scope = value(PathScope.create(defaultOptions));
  await exchange(async send => {
    await send({ target: route + "/orders?note=one" }, async req => {
      assert.equal(req.url, "/orders?note=one");
      assert.equal(Reflect.get(req, "baseUrl"), route);
      assert.equal(Reflect.get(req, "originalUrl"), route + "/orders?note=one");
      assert.equal(value(await scopeRequest(req, scope)).tenant, "acme");
    });
    await send({ target: route }, async req => {
      assert.equal(req.url, "/");
      assert.equal(value(await scopeRequest(req, scope)).tenant, "acme");
    });
    await send({ target: route + "/orders" }, async req => {
      req.url = "/elsewhere";
      refusal(await scopeRequest(req, scope), "path_rewritten");
    });
    await send({ target: route + "/orders?note=one" }, async req => {
      req.url = "/orders?note=two";
      refusal(await scopeRequest(req, scope), "invalid_query");
    });
  }, handler => {
    const app = express();
    app.use((req: IncomingMessage, res: ServerResponse, next: () => void) => {
      void captureRequest(req).then(result => {
        if (result.ok) next();
        else res.writeHead(500).end();
      });
    });
    const router = express.Router();
    router.use(handler);
    app.use(route, router);
    return createServer(app);
  });
});

test("scope validates the entire captured query before looking at every selector name", async () => {
  const extraNames = ["customer"];
  const extraHeaders = ["x-customer"];
  let lookups = 0;
  const scope = value(PathScope.create({
    template: "/tenants/:org/*", tenant: "org", refuseNames: extraNames, refuseHeaders: extraHeaders,
    principalTenant: () => { lookups++; return ok("acme"); },
  }));
  extraNames.length = 0;
  extraHeaders.length = 0;
  await exchange(async send => {
    await send({ fields: [["X-Tenant-ID", "other"]] }, async req => {
      delete req.headers["x-tenant-id"];
      refusal(await scopeRequest(req, scope), "scope_in_header");
    });
    await send({ target: route + "?note=%FF" }, async req => {
      req.headers["x-customer"] = "other";
      refusal(await scopeRequest(req, scope), "scope_in_header");
    });
    for (const [query, reason] of [
      ["%74enant=other", "scope_in_query"], ["a%5Btenant%5D=other", "scope_in_query"],
      ["tenant%5B%5D=other", "scope_in_query"], ["a%5Borg%5D=other", "scope_in_query"],
      ["%5Btenant%5D=other", "scope_in_query"], ["tenant%5Bx%5Dy=other", "scope_in_query"],
      ["note%5Btenant%5D_suffix=other", "scope_in_query"],
      ["customer=other", "scope_in_query"], ["note=%FF", "invalid_query"], ["%FF=note", "invalid_query"],
      ["tenant=other&note=%FF", "invalid_query"], ["a" + "%5Bb%5D".repeat(32) + "=one", "invalid_query"],
      ["filters%5B%74enant_id%5D=other&filters=plain", "scope_in_query"],
      ["filters%5Btenant_id%5D=other&filters%5B%5D=plain", "scope_in_query"],
    ] as const) {
      await send({ target: route + "?" + query }, async req => {
        Object.defineProperty(req, "query", { get: () => assert.fail("framework query read") });
        refusal(await scopeRequest(req, scope), reason);
      });
    }
    await send({ target: route + "?" }, async req => {
      req.url = route;
      refusal(await scopeRequest(req, scope), "invalid_query");
    });
    assert.equal(lookups, 0);
    for (const query of [
      "filters=tenant_id&filters%5B%5D=tenant", "a" + "%5Bb%5D".repeat(31) + "=one", "note=two+words&n=%EF%BB%BF",
      "note%5Bitem%5D_suffix=one",
    ]) {
      await send({ target: route + "?" + query }, async req => {
        assert.equal(value(await scopeRequest(req, scope)).captures.org, "acme");
      });
    }
    assert.equal(lookups, 4);
  });
});

test("scope inspects retained form and JSON bytes before lookup", async () => {
  let lookups = 0;
  const scope = value(PathScope.create({
    ...defaultOptions, principalTenant: () => { lookups++; return ok("acme"); },
  }));
  const deep = (inner: string) => '{"a":'.repeat(5) + inner + "}".repeat(5);
  const long = (last: string) => '{"items":[' + "0,".repeat(64) + last + "]}";
  const many = Array.from({ length: 65 }, (_, i) => '"m' + i + '":null').join(",");
  const boundary = "--test\r\ncontent-disposition: form-data; name=\"note\"\r\n\r\nok\r\n--test--\r\n";
  await exchange(async send => {
    for (const [body, fields, reason] of [
      ['{"items":[{"tenant_id":"other"}]}', json, "scope_in_body"],
      ['{"filters":{"tenant_id":"other"},"filters":"plain"}', json, "scope_in_body"],
      ['{"filters":"plain","filters":{"tenant_id":"other"}}', json, "scope_in_body"],
      [deep('{"tenant":"other"}'), json, "scope_in_body"],
      [long('{"tenant":"other"}'), json, "scope_in_body"],
      ['{"\\u0074enant":"other"}', json, "scope_in_body"],
      ["a[tenant]=other&a=plain", form, "scope_in_body"],
      ["tenant[]=other", form, "scope_in_body"],
      ["[tenant]=other", form, "scope_in_body"],
      ["tenant[x]y=other", form, "scope_in_body"],
      ["a%5Btenant%5D=other&a[]=plain", form, "scope_in_body"],
      ["note=%FF", form, "body_uninspected"],
      ["tenant=other&note=%ZZ", form, "body_uninspected"],
      ["note%FF=ok", form, "body_uninspected"],
      ["a" + "[b]".repeat(32) + "=one", form, "body_uninspected"],
      [boundary, [["Content-Type", "multipart/form-data; boundary=test"]], "body_uninspected"],
      ['[{"tenant":"other"}]', json, "body_uninspected"],
      ['{"tenant":1} invalid', json, "body_uninspected"],
      ['{"a":"\\ud800"}', json, "body_uninspected"],
      ["{}", [], "body_uninspected"],
      ["{}", [...json, ...json], "body_uninspected"],
      [Buffer.from([0xff]), json, "body_uninspected"],
    ] as const) {
      await send({ body, fields }, async req => {
        Object.defineProperty(req, "body", { get: () => assert.fail("framework body read") });
        refusal(await scopeRequest(req, scope), reason);
      });
    }
    for (const contentType of [undefined, "application/vnd.api+json", ["application/json", "application/json"]]) {
      await send({ body: "{}", fields: json }, async req => {
        if (contentType === undefined) delete req.headers["content-type"];
        else Reflect.set(req.headers, "content-type", contentType);
        refusal(await scopeRequest(req, scope), "body_uninspected");
      });
    }
    assert.equal(lookups, 0);
    for (const [body, fields] of [
      [deep('{"count":1}'), json], [long("0"), json], ["{" + many + "}", json],
      ['{"text":"\\uffff"}', [["Content-Type", "Application/vnd.example+JSON; charset=utf-8"]]],
      ["filters=tenant_id&note=two+words", form], [Buffer.from("note=é"), form],
      ["", [["Content-Type", "multipart/form-data"]]],
    ] as const) {
      await send({ body, fields }, async req => {
        Object.defineProperty(req, "body", { get: () => assert.fail("framework body read") });
        assert.equal(value(await scopeRequest(req, scope)).tenant, "acme");
      });
    }
    assert.equal(lookups, 7);
  });
});

test("principal lookup requires exact agreement and a live child context", async () => {
  await exchange(async send => {
    const bad: PathScopeOptions["principalTenant"][] = [
      () => ok("other"), () => ok("Acme"), () => "acme" as never, () => ({ ok: false }) as never,
      () => { throw new Error("unavailable"); }, async () => { throw new Error("denied"); },
    ];
    for (const principalTenant of bad) {
      await send({}, async req => {
        const scope = value(PathScope.create({ ...defaultOptions, principalTenant }));
        refusal(await scopeRequest(req, scope), "tenant_mismatch");
      });
    }
    for (const limit of ["lookup", "caller"] as const) {
      await send({}, async req => {
        const waiting = Promise.withResolvers<Result<string>>();
        const entered = Promise.withResolvers<Context>();
        const abort = new AbortController();
        const caller = value(withDeadline({ timeoutMs: 5000, signal: abort.signal }));
        const scope = value(PathScope.create({
          ...defaultOptions, lookupTimeoutMs: limit === "lookup" ? 100 : 10_000,
          principalTenant: (_principal, context) => { entered.resolve(context); return waiting.promise; },
        }));
        const pending = scopeRequest(req, scope, { context: caller });
        const child = await Promise.race([entered.promise, pending.then(result => assert.fail(JSON.stringify(result)))]);
        assert.notEqual(child, caller);
        if (limit === "caller") {
          assert.equal(child.deadline, caller.deadline);
          abort.abort();
        } else {
          assert.ok(child.deadline < caller.deadline);
        }
        const rejected = await pending;
        refusal(rejected, "tenant_lookup_timeout");
        assert.ok(child.signal.aborted);
        waiting.resolve(ok("acme"));
        await waiting.promise;
        assert.equal(requestScope(req), rejected);
        abort.abort();
      });
    }
  });
});

test("a second scope call or a live rewrite prevents an in-flight lookup from binding", async () => {
  await exchange(async send => {
    for (const change of ["repeat", "route"] as const) {
      await send({}, async req => {
        const waiting = Promise.withResolvers<Result<string>>();
        const entered = Promise.withResolvers<void>();
        const scope = value(PathScope.create({
          ...defaultOptions, lookupTimeoutMs: 5000,
          principalTenant: () => { entered.resolve(); return waiting.promise; },
        }));
        const pending = scopeRequest(req, scope);
        await Promise.race([entered.promise, pending.then(result => assert.fail(JSON.stringify(result)))]);
        unbound(req);
        if (change === "repeat") {
          const second = await scopeRequest(req, scope);
          refusal(second, "already_scoped");
          assert.equal(requestScope(req), second);
          waiting.resolve(ok("acme"));
          assert.equal(await pending, second);
          assert.equal(requestScope(req), second);
        } else {
          req.url = "/tenants/other";
          waiting.resolve(ok("acme"));
          const rejected = await pending;
          refusal(rejected, "path_rewritten");
          assert.equal(requestScope(req), rejected);
        }
      });
    }
  });
});
