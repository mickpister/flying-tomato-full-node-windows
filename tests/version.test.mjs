// Release version check: the container's package version, the phone's package version, the Android
// versionName and the robustness anchor's "release" are the same string. protocol.mjs VERSION is a frozen
// wire constant and is not a release number.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const phoneDir = process.env.TOMATO_PHONE_DIR
  ? path.resolve(process.env.TOMATO_PHONE_DIR)
  : fs.existsSync(path.resolve(root, "../tomato-test-1/package.json"))
    ? path.resolve(root, "../tomato-test-1")
    : path.resolve(root, "../flying-tomato");
const havePhone = fs.existsSync(path.join(phoneDir, "package.json"));
const skip = havePhone ? false : "the sibling flying-tomato checkout is not present";
const RELEASE_RE = /^\d+\.\d+(?:\.\d+)?$/;

const pkg = (dir) => JSON.parse(fs.readFileSync(path.join(dir, "package.json"), "utf8")).version;

test("container package version is 0.01 and matches the anchor release", () => {
  const version = pkg(root);
  assert.match(version ?? "", RELEASE_RE, "package.json has no valid release version");
  assert.equal(version, "0.01", "package.json version must be standardized at 0.01");
  const anchor = JSON.parse(fs.readFileSync(path.join(root, "docs/robustness/ANCHOR.json"), "utf8"));
  assert.equal(anchor.release, version, "ANCHOR.json release differs from the package version");
});

test("phone package version and Android versionName match the container's", { skip }, () => {
  assert.equal(pkg(phoneDir), pkg(root), "flying-tomato package.json version differs from the container's");
  const text = fs.readFileSync(path.join(phoneDir, "android/app/build.gradle.kts"), "utf8");
  const name = /versionName\s*=\s*"([^"]*)"/.exec(text);
  assert.ok(name, "build.gradle.kts has no versionName");
  assert.equal(name[1], pkg(root), "Android versionName differs from the container's package version");
});

test("protocol VERSION stays the frozen wire constant", async () => {
  const { VERSION } = await import("../protocol.mjs");
  assert.equal(VERSION, "0.01");
});
