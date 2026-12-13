import assert from "node:assert/strict";
import http from "node:http";
import test from "node:test";
import { LIMITS } from "../contract.mjs";
import { boot } from "./support/harness.mjs";

const { server } = await boot();
const listener = http.createServer(server.handle);
await new Promise((resolve) => listener.listen(0, "127.0.0.1", resolve));
const port = listener.address().port;
test.after(() => listener.close());

function send(method, path, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method, path, headers }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, json: JSON.parse(Buffer.concat(chunks).toString() || "{}") }));
    });
    req.on("error", reject);
    req.end(body);
  });
}

test("a reply carries its length and is never cached", async () => {
  const r = await send("GET", "/v1/health");
  assert.equal(r.status, 200);
  assert.equal(r.headers["cache-control"], "no-store");
  assert.ok(Number(r.headers["content-length"]) > 0);
});

test("bad JSON and non-objects are refused cleanly", async () => {
  assert.equal((await send("POST", "/v1/score", "{nope")).status, 400);
  assert.equal((await send("POST", "/v1/score", "[1,2]")).status, 400);
});

test("an unknown route is a 404", async () => {
  assert.equal((await send("GET", "/v1/nothing")).status, 404);
});

test("a request over the body limit is cut off with 413", async () => {
  const big = Buffer.alloc(LIMITS.bodyBytes + 1024, 97);
  try {
    const r = await send("POST", "/v1/swarm", big);
    assert.equal(r.status, 413);
  } catch (err) {
    // The server may close the socket as it answers. Either way the body was not read in full.
    assert.match(String(err.code || err.message), /ECONNRESET|EPIPE|socket hang up/);
  }
});

test("GET with a query string reaches the route", async () => {
  const r = await send("GET", "/v1/rarest?have=abc");
  assert.equal(r.status, 200);
});
