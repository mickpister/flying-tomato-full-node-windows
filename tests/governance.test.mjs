// Governance checks: the robustness docs and the leak vectors are the same in both repositories, the workplan
// counts match its items, and the container's LEAK filter agrees with every shared leak vector.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const phoneDir = process.env.TOMATO_PHONE_DIR
  ? path.resolve(process.env.TOMATO_PHONE_DIR)
  : fs.existsSync(path.resolve(root, "../tomato-test-1/src/lib/flyingtomato/contract.mjs"))
    ? path.resolve(root, "../tomato-test-1")
    : path.resolve(root, "../flying-tomato");
const havePhone = fs.existsSync(path.join(phoneDir, "src/lib/flyingtomato/contract.mjs"));
const skip = havePhone ? false : "the sibling flying-tomato checkout is not present";

process.env.TOMATO_DATA ||= fs.mkdtempSync(path.join(os.tmpdir(), "ft-gov-"));
const { LEAK } = await import("../server.mjs");

const MIRRORED = ["docs/robustness/ANCHOR.json", "docs/robustness/CHANGELOG.md", "docs/robustness/WORKPLAN.json", "docs/robustness/SCHEMATIC.md", "tests/leak-vectors.json"];

test("robustness docs and leak vectors are byte-identical to the phone repo's", { skip }, () => {
  for (const f of MIRRORED) assert.ok(fs.readFileSync(path.join(root, f)).equals(fs.readFileSync(path.join(phoneDir, f))), `${f} differs from the phone repo's copy`);
});

test("workplan counts match its items and every closed item names evidence", () => {
  const plan = JSON.parse(fs.readFileSync(path.join(root, "docs/robustness/WORKPLAN.json"), "utf8"));
  assert.ok(plan.items.length >= 150);
  assert.deepEqual(plan.items.map((item) => item.id), plan.items.map((_, i) => i + 1), "items are numbered 1, 2, 3 ... with no gaps");
  const counts = { done: 0, partial: 0, open: 0 };
  for (const item of plan.items) {
    assert.ok(item.status in counts, `item ${item.id} has status ${item.status}`);
    counts[item.status] += 1;
    if (item.status === "done") assert.ok(item.evidence, `item ${item.id} is done without evidence`);
  }
  assert.deepEqual(plan.counts, counts);
});

test("the container's LEAK filter agrees with every shared leak vector", () => {
  const { vectors } = JSON.parse(fs.readFileSync(path.join(here, "leak-vectors.json"), "utf8"));
  assert.ok(vectors.length >= 10);
  for (const v of vectors) assert.equal(LEAK.test(v.text), v.address, v.text);
  assert.equal(LEAK.source, "(?:\\d{1,3}\\.){3}\\d{1,3}|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,}|mailto:|@[a-z0-9.-]+\\.[a-z]{2,}|<\\?php|application\\/x-shockwave-flash");
  assert.equal(LEAK.flags, "i");
});

test("the README documents the running notes and every rate limit exactly as server.mjs sets it", () => {
  const readme = fs.readFileSync(path.join(root, "README.md"), "utf8");
  const src = fs.readFileSync(path.join(root, "server.mjs"), "utf8");
  for (const words of ["sam.key", "TOMATO_SWARM_MAX", "edPub", "`put`", "`find`", "`roster`", "`beat`", "`drop`", "enroll <handle>", "## Rate limits"]) assert.ok(readme.includes(words), `README lacks ${words}`);
  const limits = [...src.matchAll(/take\("([a-z-]+)", (\d+), ([\d.]+)\)/g)];
  assert.ok(limits.length >= 15);
  for (const [, name, cap, rate] of limits) assert.ok(readme.includes(`| \`${name}\` | ${cap} | ${rate} |`), `README rate row for ${name}`);
});
