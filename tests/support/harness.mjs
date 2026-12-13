import fs from "node:fs";
import os from "node:os";
import path from "node:path";

/** A fresh data directory per test file. server.mjs reads TOMATO_DATA once, at import. */
export async function boot() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ft-node-"));
  process.env.TOMATO_DATA = dir;
  fs.writeFileSync(path.join(dir, "destination.txt"), "A".repeat(520));
  const server = await import("../../server.mjs");
  const call = async (method, p, body = {}) => {
    try {
      return { ok: true, value: await server.route(method, new URL(p, "http://x.invalid"), body) };
    } catch (err) {
      return { ok: false, error: err.message, status: err.status ?? 400 };
    }
  };
  return { server, call, dir };
}
