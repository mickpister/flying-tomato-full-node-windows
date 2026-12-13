/**
 * Windows Full-Node Stack Verification (v0.01):
 *   1. win/windows.mjs: Desktop vs Windows Server paths, NT AUTHORITY\LocalService Task Scheduler XML,
 *      Mainnet/Testnet isolation, Windows Defender Firewall + netsh portproxy + IPv6 PMTUD/NDP rules
 *   2. win/FlyingTomatoApp.cs & win/FlyingTomatoApp.csproj: WebView2 + Windows DPAPI shell boundaries
 *   3. gui/ipc-crypto.js: pure-JS RFC-7748 X25519 parity with @noble/curves
 *   4. gui/gui-server.mjs + gui/crypto-engine.mjs: authenticated X25519+HKDF-SHA256+AES-256-GCM encrypted IPC,
 *      anti-replay monotonic seq (409), DNS-rebinding/Origin defense (403), unauthenticated refusal (401),
 *      strict CSP (zero unsafe-inline), zero admin.token leak, and all 9 integrated Android-parity workspaces
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { x25519 } from "@noble/curves/ed25519.js";
import { bytesToHex, randomBytes } from "@noble/hashes/utils.js";
import { PUBLIC_EXIT_CONFIRMATION } from "../distributed.mjs";
import { createGuiServer, guiEnabled, sealClientRpcEnvelope } from "../gui/gui-server.mjs";
import { x25519PublicKey, x25519ScalarMult } from "../gui/ipc-crypto.js";
import {
  WIN_SERVER_ACCOUNT,
  buildWinServiceEnv,
  renderWinFirewallRules,
  renderWinTaskXml,
  winDataDir,
  winLogDir,
} from "../win/windows.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function httpReq({ port, method = "GET", reqPath = "/", headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const payload = body === null ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body));
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        path: reqPath,
        method,
        headers: {
          ...(payload.length ? { "content-type": "application/json", "content-length": payload.length } : {}),
          ...headers,
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // HTML/text response
          }
          resolve({ status: res.statusCode || 0, headers: res.headers, text, json });
        });
      },
    );
    req.on("error", reject);
    if (payload.length) req.write(payload);
    req.end();
  });
}

test("win/windows.mjs: Desktop vs Server paths, LocalService Task XML, GUI toggle & Defender Firewall/portproxy rules", () => {
  assert.equal(
    winDataDir({ mode: "desktop", network: "mainnet", localAppData: "C:\\Users\\alice\\AppData\\Local" }),
    "C:\\Users\\alice\\AppData\\Local\\FlyingTomato\\live",
  );
  assert.equal(
    winDataDir({ mode: "server", network: "testnet", programData: "C:\\ProgramData" }),
    "C:\\ProgramData\\FlyingTomato\\testnet",
  );
  assert.equal(
    winLogDir({ mode: "server", network: "live", programData: "C:\\ProgramData" }),
    "C:\\ProgramData\\FlyingTomato\\Logs\\live",
  );

  const srvEnv = buildWinServiceEnv({
    mode: "server",
    network: "testnet",
    guiEnabled: false,
    exitMode: "public",
    families: "v4,v6",
    i2pPort: 14567,
    abuseContact: "abuse@example.org",
  });
  assert.equal(srvEnv.version, "0.01");
  assert.equal(srvEnv.env.TOMATO_GUI, "0");
  assert.equal(srvEnv.env.TOMATO_NETWORK, "testnet");
  assert.equal(srvEnv.env.TOMATO_ABUSE_CONTACT, "abuse@example.org");

  const nodeTask = renderWinTaskXml({ kind: "node", ...srvEnv });
  assert.ok(nodeTask.includes("FlyingTomato-Node-testnet"));
  assert.ok(nodeTask.includes(`<UserId>${WIN_SERVER_ACCOUNT}</UserId>`));
  assert.ok(nodeTask.includes("<BootTrigger>"));
  assert.ok(nodeTask.includes("<RunLevel>LeastPrivilege</RunLevel>"));

  const guiTask = renderWinTaskXml({ kind: "gui", mode: "desktop", network: "live" });
  assert.ok(guiTask.includes("FlyingTomato-GUI-live"));
  assert.ok(guiTask.includes("<LogonTrigger>"));
  assert.ok(guiTask.includes("-Role gui"));

  const fwTask = renderWinTaskXml({ kind: "firewall", mode: "server", network: "live", exitMode: "public", i2pPort: 14567, allowSsh: true });
  assert.ok(fwTask.includes("FlyingTomato-Firewall-live"));
  assert.ok(fwTask.includes("ft-exit-win.ps1"));
  assert.ok(fwTask.includes("-AllowSsh"));

  const fwPriv = renderWinFirewallRules({ mode: "private" });
  assert.ok(fwPriv.includes("-DefaultInboundAction Block"));
  assert.ok(fwPriv.includes("FlyingTomato-Block-ICMPv4-Echo"));
  assert.ok(fwPriv.includes("FlyingTomato-Block-ICMPv6-Echo"));
  assert.ok(fwPriv.includes("IcmpType 1,2,3,4,134,135,136"));
  assert.ok(!fwPriv.includes("LocalPort 80"));

  const fwPub = renderWinFirewallRules({ mode: "public", i2pPort: 14567, noticePort: 8080, allowSsh: true, allowRdp: true });
  assert.ok(fwPub.includes("-LocalPort 22"));
  assert.ok(fwPub.includes("-LocalPort 3389"));
  assert.ok(fwPub.includes("-LocalPort 14567"));
  assert.ok(fwPub.includes("-LocalPort 80"));
  assert.ok(fwPub.includes("netsh interface portproxy add v4tov4 listenport=80 listenaddress=0.0.0.0 connectport=8080 connectaddress=127.0.0.1"));
  assert.ok(fwPub.includes("netsh interface portproxy add v6tov6 listenport=80 listenaddress=:: connectport=8080 connectaddress=::1"));
  assert.throws(() => renderWinFirewallRules({ mode: "public", i2pPort: 0 }));

  assert.equal(guiEnabled({ TOMATO_GUI: "1" }), true);
  assert.equal(guiEnabled({ TOMATO_GUI: "0" }), false);
  assert.equal(guiEnabled({ TOMATO_GUI: "false" }), false);

  const csproj = fs.readFileSync(path.join(root, "win/FlyingTomatoApp.csproj"), "utf8");
  assert.ok(csproj.includes("<Version>0.01</Version>"));
  assert.ok(csproj.includes("Microsoft.Web.WebView2"));
  assert.ok(csproj.includes("System.Security.Cryptography.ProtectedData"));
});

test("gui/ipc-crypto.js: pure-JS RFC-7748 X25519 matches @noble/curves byte-for-byte", () => {
  const privA = randomBytes(32);
  const privB = randomBytes(32);
  assert.equal(bytesToHex(x25519PublicKey(privA)), bytesToHex(x25519.getPublicKey(privA)));
  assert.equal(bytesToHex(x25519PublicKey(privB)), bytesToHex(x25519.getPublicKey(privB)));
  const sharedPure = x25519ScalarMult(privA, x25519.getPublicKey(privB));
  const sharedNoble = x25519.getSharedSecret(privA, x25519.getPublicKey(privB));
  assert.equal(bytesToHex(sharedPure), bytesToHex(sharedNoble));
});

test("gui/gui-server.mjs + gui/crypto-engine.mjs: authenticated X25519+AES-256-GCM IPC, anti-replay, zero admin.token leak, and all 9 integrated workspaces", async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "ft-win-gui-"));
  process.env.TOMATO_DATA = dataDir;
  const srvMod = await import("../server.mjs");

  const nodeSrv = http.createServer(srvMod.handle);
  const nodePort = await new Promise((resolve) => nodeSrv.listen(0, "127.0.0.1", () => resolve(nodeSrv.address().port)));

  const gui = createGuiServer({
    port: 0,
    nodeUrl: `http://127.0.0.1:${nodePort}`,
    dataDir: srvMod.DATA,
    getToken: () => srvMod.adminToken(),
  });
  const { port: guiPort, sessionToken, serverXPub, sessionFile } = await gui.start();

  let seq = 0;
  async function rpc(action, params = {}) {
    seq += 1;
    const sealed = sealClientRpcEnvelope({ serverXPubHex: serverXPub, seq, action, params });
    const res = await httpReq({
      port: guiPort,
      method: "POST",
      reqPath: "/api/rpc",
      headers: { "x-ft-session": sessionToken },
      body: sealed.envelope,
    });
    assert.equal(res.status, 200, `Encrypted RPC ${action} transport failed: ${res.text}`);
    assert.equal(res.text.includes(srvMod.adminToken()), false, "admin.token must never appear on IPC wire");
    return sealed.openResponse(res.json);
  }

  try {
    // 1. Static assets served with strict CSP (zero unsafe-inline, frame-ancestors 'none') & restricted session file
    const home = await httpReq({ port: guiPort, reqPath: "/" });
    assert.equal(home.status, 200);
    assert.ok(home.text.includes("Flying Tomato"));
    const csp = String(home.headers["content-security-policy"] || "");
    assert.ok(csp.includes("frame-ancestors 'none'"));
    assert.ok(csp.includes("script-src 'self'"));
    assert.equal(csp.includes("unsafe-inline"), false);
    assert.equal(fs.existsSync(sessionFile), true);
    if (process.platform !== "win32") {
      assert.equal(fs.statSync(sessionFile).mode & 0o777, 0o600);
    }

    // 2. DNS-rebinding Host header blocked (403) & Cross-Origin blocked (403)
    const rebind = await httpReq({ port: guiPort, reqPath: "/api/handshake", headers: { host: "evil.attacker.example:8788", "x-ft-session": sessionToken } });
    assert.equal(rebind.status, 403);
    const badOrigin = await httpReq({ port: guiPort, reqPath: "/api/handshake", headers: { origin: "https://evil.example", "x-ft-session": sessionToken } });
    assert.equal(badOrigin.status, 403);

    // 3. Zero unauthenticated API endpoints (401 without valid X-FT-Session)
    const noAuthHs = await httpReq({ port: guiPort, reqPath: "/api/handshake" });
    assert.equal(noAuthHs.status, 401);
    const noAuthRpc = await httpReq({ port: guiPort, method: "POST", reqPath: "/api/rpc", body: {} });
    assert.equal(noAuthRpc.status, 401);

    // 4. Authenticated handshake returns v0.01 + serverXPub
    const hs = await httpReq({ port: guiPort, reqPath: "/api/handshake", headers: { "x-ft-session": sessionToken } });
    assert.equal(hs.status, 200);
    assert.equal(hs.json.version, "0.01");
    assert.equal(hs.json.encryptedIpc, true);
    assert.equal(hs.json.serverXPub, serverXPub);

    // 5. Encrypted overview & strictly monotonic seq anti-replay check (409 on replay)
    const ov = await rpc("node.overview");
    assert.equal(ov.status, 200);
    assert.equal(ov.data.ok, true);
    assert.equal(ov.data.version, "0.01");
    assert.equal(ov.data.genesis.anchorHex.length, 128);
    assert.equal(JSON.stringify(ov.data).includes(srvMod.adminToken()), false);

    const replayEnv = sealClientRpcEnvelope({ serverXPubHex: serverXPub, seq, action: "node.overview" });
    const replayRes = await httpReq({
      port: guiPort,
      method: "POST",
      reqPath: "/api/rpc",
      headers: { "x-ft-session": sessionToken },
      body: replayEnv.envelope,
    });
    assert.equal(replayRes.status, 409);

    // 6. Workspace 1: In-process Vault create, lock (memory zeroize), and unlock
    const created = await rpc("vault.create", { handle: "winowner", displayName: "Win Owner", passphrase: "test-passphrase-2026" });
    assert.equal(created.status, 200, JSON.stringify(created.data));
    assert.equal(created.data.phrase.split(" ").length, 24);
    assert.match(created.data.identity.evmAddress, /^0x[0-9a-fA-F]{40}$/);
    assert.match(created.data.identity.btcAddress, /^bc1q/);
    assert.match(created.data.identity.phoneNumber, /^\d{10}$/);

    const locked = await rpc("vault.lock");
    assert.equal(locked.status, 200);
    const lockedStatus = await rpc("vault.status");
    assert.equal(lockedStatus.data.unlocked, false);

    const badUnlock = await rpc("vault.unlock", { passphrase: "wrong-passphrase" });
    assert.equal(badUnlock.status, 400);

    const unlocked = await rpc("vault.unlock", { passphrase: "test-passphrase-2026" });
    assert.equal(unlocked.status, 200, JSON.stringify(unlocked.data));
    assert.equal(unlocked.data.ok, true);
    assert.equal(unlocked.data.identity.edPub, created.data.identity.edPub);

    // 7. Workspace 2: E2EE Chats & forward-secret Circles with epoch rotation
    const sent = await rpc("chat.send", { text: "Encrypted hello over Windows IPC" });
    assert.equal(sent.status, 200);
    assert.equal(sent.data.message.wireEnvelope.v, 1);

    const circ = await rpc("circle.create", { name: "Windows Core Team" });
    assert.equal(circ.status, 200);
    const cMsg = await rpc("circle.send", { circleId: circ.data.circle.id, text: "Epoch 1 secret" });
    assert.equal(cMsg.status, 200);
    const rot = await rpc("circle.rotate", { circleId: circ.data.circle.id });
    assert.equal(rot.status, 200);
    assert.equal(rot.data.epoch, 2);

    // 8. Workspace 3: Voice frame self-test & Route Lab multi-hop garlic
    const voice = await rpc("voice.test");
    assert.equal(voice.status, 200);
    assert.equal(voice.data.ok, true);
    const rlab = await rpc("routelab.test", { hops: 3 });
    assert.equal(rlab.status, 200);
    assert.equal(rlab.data.ok, true);
    assert.equal(rlab.data.hops, 3);

    // 9. Workspace 4: People Discovery (real secp256k1 zkroll), Mutual Keyring & FTPK Keyserver + Leaf-0 Merkle
    const pubDisc = await rpc("discover.publish", { listed: true });
    assert.equal(pubDisc.status, 200, JSON.stringify(pubDisc.data));
    const foundDisc = await rpc("discover.find", { query: "@winowner" });
    assert.equal(foundDisc.status, 200);
    const hit = foundDisc.data.record || (Array.isArray(foundDisc.data.records) ? foundDisc.data.records[0] : null);
    assert.equal(hit?.edPub, created.data.identity.edPub);

    const cert = await rpc("keyring.certify", { peerEdPub: created.data.identity.edPub, handle: "winowner" });
    assert.equal(cert.status, 200);
    assert.equal(cert.data.ok, true);

    const ksPut = await rpc("dins.publishKeyserver");
    assert.equal(ksPut.status, 200, JSON.stringify(ksPut.data));
    const ksGet = await rpc("dins.lookupKeyserver", { handle: "winowner" });
    assert.equal(ksGet.status, 200, JSON.stringify(ksGet.data));
    assert.equal(ksGet.data.merkleVerified, true);
    assert.equal(ksGet.data.opened.payload?.handle ?? ksGet.data.opened.handle, "winowner");

    // 10. Workspace 5: Multi-Chain Web3 Wallet signing (EIP-191 65-byte EVM + Solana)
    const wSum = await rpc("wallet.summary");
    assert.equal(wSum.status, 200);
    assert.equal(wSum.data.evm.address, created.data.identity.evmAddress);
    const wSigEvm = await rpc("wallet.sign", { chain: "evm", message: "Sign Windows v0.01" });
    assert.equal(wSigEvm.status, 200);
    assert.match(wSigEvm.data.signature, /^0x[0-9a-f]{130}$/);
    const wSigSol = await rpc("wallet.sign", { chain: "solana", message: "Sign Solana v0.01" });
    assert.equal(wSigSol.status, 200);
    assert.equal(wSigSol.data.signature.length, 128);

    // 11. Workspace 6: Encrypted Swarm (AES-256-GCM + RS(4,2)) & Private Mirror
    const plainPayload = Buffer.from("Zero-knowledge Windows encrypted swarm payload v0.01").toString("base64");
    const up = await rpc("swarm.upload", { name: "secret.txt", dataBase64: plainPayload });
    assert.equal(up.status, 200);
    const down = await rpc("swarm.download", { token: up.data.token });
    assert.equal(down.status, 200);
    assert.equal(down.data.dataBase64, plainPayload);

    const mPut = await rpc("mirror.put", { name: "notes.txt", dataBase64: plainPayload });
    assert.equal(mPut.status, 200);
    const mRest = await rpc("mirror.restore", { name: "notes.txt" });
    assert.equal(mRest.status, 200);
    assert.equal(mRest.data.dataBase64, plainPayload);

    // 12. Workspace 7: Signed DINS Site publish & read
    const sPub = await rpc("site.publish", { name: "winsite", html: "<h1>Hello Native Windows v0.01</h1>" });
    assert.equal(sPub.status, 200);
    const sRead = await rpc("site.read", { name: "winsite" });
    assert.equal(sRead.status, 200);
    assert.ok(String(sRead.data.html || "").includes("Hello Native Windows v0.01"));

    // 13. Workspaces 8 & 9: Full Node RSAC owner registration, dispositions, subnets, ports & Opt-In Exit
    const regOwner = await rpc("node.registerOwner");
    assert.equal(regOwner.status, 200);
    assert.equal(regOwner.data.owner, created.data.identity.rsacPub);

    const disp = await rpc("node.dispositions", { passive: true, active: true, miner: false });
    assert.equal(disp.status, 200);
    assert.deepEqual(disp.data.localCodes, ["0x1098", "0xe9dc"]);

    const sub = await rpc("node.subnetAdd", { label: "winweb" });
    assert.equal(sub.status, 200);
    assert.equal(sub.data.label, "winweb");

    const prt = await rpc("node.portOpen", { subnet: sub.data.id, svc: "site", access: "public" });
    assert.equal(prt.status, 200);
    assert.equal(prt.data.access, "public");

    const priv = await rpc("node.exitPrivate", {
      checkboxConfirmed: true,
      policy: { mode: "listed", listedHosts: ["rpc.chain.org:443"] },
    });
    assert.equal(priv.status, 200);
    assert.equal(priv.data.mode, "private");

    const dis = await rpc("node.exitDisable");
    assert.equal(dis.status, 200);
    assert.equal(dis.data.mode, "none");

    const pubFail = await rpc("node.exitPublic", {
      families: ["v4"],
      i2pPort: 14567,
      i2pReachability: { v4: true, v6: false },
      abuseContact: "abuse@example.org",
      checkboxConfirmed: true,
      typedConfirmation: "WRONG PHRASE",
    });
    assert.equal(pubFail.status, 400);

    const pubOk = await rpc("node.exitPublic", {
      families: ["v4"],
      i2pPort: 14567,
      i2pReachability: { v4: true, v6: false },
      abuseContact: "abuse@example.org",
      checkboxConfirmed: true,
      typedConfirmation: PUBLIC_EXIT_CONFIRMATION,
    });
    assert.equal(pubOk.status, 200);
    assert.equal(pubOk.data.mode, "public");
    assert.deepEqual(pubOk.data.activeFamilies, ["v4"]);
  } finally {
    await gui.stop();
    await new Promise((resolve) => nodeSrv.close(() => resolve()));
  }
});
