/**
 * Live end-to-end runtime verification for full-node distributed daemons (runtime.mjs, install.sh,
 * docker-compose.exit.yml, scripts/ft-exit-host.sh):
 *   1. Live vs Testnet networkMode + install.sh dry-run generation for live/testnet & exit modes
 *   2. Dynamic i2pd.conf rendering (Decision 2: ipv4/ipv6, fixed port, NTCP2+SSU2, notransit default, I2PControl)
 *      + live local I2PControl JSON-RPC reachability polling feeding portd.refreshRound()
 *   3. Live HTTP Port-80 Notice Server + checkNoticeEndpoint + live external spot audit (pass & fail)
 *   4. Live ExitRelayEngine dialing real TCP servers through Private Exit (cert + listed policy, stranger rejected
 *      before BEGIN) and Public Exit (RLN admission, double-use slashing, policy enforcement, stream pinning)
 *   5. Live SamTunnelManager make-before-break port forwarding over real loopback sockets
 *   6. Live bidirectional 3DH + 514-byte PRF λ-tagged WFQ + cover-traffic LinkChannel over real TCP sockets
 *   7. Sandboxed deterministic WebAssembly compute worker execution + Ed25519 signed result verification
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToHex, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  CHANNEL_CLASSES,
  PUBLIC_EXIT_CONFIRMATION,
  buildRlnMemberTree,
  certifyNode,
  createRlnMember,
  deriveOwnerKey,
  epochOf,
  makePrivateExitHello,
  makeRlnAdmission,
  roundOf,
  verifyComputeResult,
  verifyExitAudit,
} from "../distributed.mjs";
import { createPortDaemon } from "../portd.mjs";
import {
  ExitRelayEngine,
  SamTunnelManager,
  acceptLinkChannel,
  checkNoticeEndpoint,
  connectLinkChannel,
  createNoticeServer,
  networkMode,
  queryI2pReachability,
  renderRuntimeI2pdConf,
  runDeterministicWasmJob,
  runExternalSpotAudit,
} from "../runtime.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function listenServer(server, host = "127.0.0.1") {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, host, () => resolve(server.address().port));
  });
}

function closeServer(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

function makeTempPortd() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ft-live-"));
  const ed = ed25519.keygen();
  const rootSeed = randomBytes(32);
  const owner = deriveOwnerKey(rootSeed);
  const netId = bytesToHex(randomBytes(32));
  const keys = { edSecret: bytesToHex(ed.secretKey), edPub: bytesToHex(ed.publicKey) };
  const portd = createPortDaemon({ DATA: dir, keys, networkId: netId, ownerPub: owner.edPub, seededOk: () => true });
  return { dir, keys, owner, netId, portd };
}

test("Native Windows Live (Mainnet) vs Testnet service config & Defender Firewall/portproxy rules", async () => {
  assert.equal(networkMode({}), "live");
  assert.equal(networkMode({ TOMATO_NETWORK: "testnet" }), "testnet");
  assert.equal(networkMode({ TOMATO_NETWORK: "LIVE" }), "live");
  assert.equal(networkMode({ TOMATO_NETWORK: "mainnet" }), "live");

  const { buildWinServiceEnv, renderWinFirewallRules, renderWinTaskXml } = await import("../win/windows.mjs");

  const cfgTestnet = buildWinServiceEnv({ mode: "desktop", guiEnabled: false, network: "testnet", exitMode: "none" });
  assert.equal(cfgTestnet.env.TOMATO_NETWORK, "testnet");
  assert.equal(cfgTestnet.env.TOMATO_EXIT_MODE, "none");
  assert.equal(cfgTestnet.env.TOMATO_GUI, "0");

  const cfgLiveExit = buildWinServiceEnv({
    mode: "server",
    guiEnabled: false,
    network: "mainnet",
    exitMode: "public",
    families: "v4,v6",
    i2pPort: 14567,
    transit: false,
    abuseContact: "abuse@example.org",
  });
  assert.equal(cfgLiveExit.env.TOMATO_NETWORK, "live");
  assert.equal(cfgLiveExit.env.TOMATO_EXIT_MODE, "public");
  assert.equal(cfgLiveExit.env.TOMATO_EXIT_FAMILIES, "v4,v6");
  assert.equal(cfgLiveExit.env.TOMATO_I2P_PORT, "14567");
  assert.equal(cfgLiveExit.env.TOMATO_I2P_TRANSIT, "false");
  assert.equal(cfgLiveExit.env.TOMATO_ABUSE_CONTACT, "abuse@example.org");

  const taskXml = renderWinTaskXml({ kind: "node", ...cfgLiveExit });
  assert.ok(taskXml.includes("FlyingTomato-Node-live"));
  assert.ok(taskXml.includes("NT AUTHORITY\\LocalService"));

  const fwRules = renderWinFirewallRules({ mode: "public", i2pPort: 14567, noticePort: 8080 });
  assert.ok(fwRules.includes("-DefaultInboundAction Block"));
  assert.ok(fwRules.includes("-LocalPort 14567"));
  assert.ok(fwRules.includes("-LocalPort 80"));
  assert.ok(fwRules.includes("netsh interface portproxy add v4tov4 listenport=80 listenaddress=0.0.0.0 connectport=8080 connectaddress=127.0.0.1"));
  assert.ok(fwRules.includes("netsh interface portproxy add v6tov6 listenport=80 listenaddress=:: connectport=8080 connectaddress=::1"));

  const psScript = fs.readFileSync(path.join(root, "win/ft-exit-win.ps1"), "utf8");
  assert.ok(psScript.includes("FlyingTomato-Block-ICMPv4-Echo"));
  assert.ok(psScript.includes("FlyingTomato-Allow-ICMPv6-PMTUD-NDP"));
});

test("Decision 2: dynamic i2pd.conf rendering & live I2PControl JSON-RPC reachability polling auto-evicts firewalled family", async () => {
  const confDefault = renderRuntimeI2pdConf({ families: ["v4", "v6"], i2pPort: 14567 });
  assert.match(confDefault, /^ipv4 = true$/m);
  assert.match(confDefault, /^ipv6 = true$/m);
  assert.match(confDefault, /^port = 14567$/m);
  assert.match(confDefault, /^ntcp2\.enabled = true$/m);
  assert.match(confDefault, /^ssu2\.enabled = true$/m);
  assert.match(confDefault, /^notransit = true$/m); // Decision 2: transit off by default
  assert.match(confDefault, /^\[i2pcontrol\]$/m);

  const confTransit = renderRuntimeI2pdConf({ families: ["v4"], i2pPort: 14567, transit: true });
  assert.match(confTransit, /^notransit = false$/m);
  assert.match(confTransit, /^ipv6 = false$/m);

  // Mock local I2PControl JSON-RPC server reporting v4 reachable (0) and v6 firewalled (2)
  let statusV4 = 0;
  let statusV6 = 0;
  const mockI2p = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      if (body.method === "Authenticate") {
        res.end(JSON.stringify({ id: body.id, jsonrpc: "2.0", result: { Token: "tok-123" } }));
      } else {
        res.end(
          JSON.stringify({
            id: body.id,
            jsonrpc: "2.0",
            result: { "i2p.router.net.status": statusV4, "i2p.router.net.status.v6": statusV6 },
          }),
        );
      }
    });
  });
  const i2pCtrlPort = await listenServer(mockI2p);
  try {
    const { portd } = makeTempPortd();
    portd.setDispositions({ passive: true, active: true, miner: false });

    const r1 = await queryI2pReachability({ port: i2pCtrlPort });
    assert.equal(r1.ok, true);
    assert.equal(r1.v4, true);
    assert.equal(r1.v6, true);

    portd.configurePublicExit({
      families: ["v4", "v6"],
      i2pPort: 14567,
      i2pReachability: { v4: r1.v4, v6: r1.v6 },
      abuseContact: "abuse@example.org",
      checkboxConfirmed: true,
      typedConfirmation: PUBLIC_EXIT_CONFIRMATION,
    });
    assert.deepEqual(portd.ownerStatus().exit.activeFamilies, ["v4", "v6"]);

    // Now v6 becomes firewalled (status = 2) -> next round refresh evicts v6 automatically!
    statusV6 = 2;
    const r2 = await queryI2pReachability({ port: i2pCtrlPort });
    assert.equal(r2.v4, true);
    assert.equal(r2.v6, false);
    const refreshed = portd.refreshRound({ i2pReachability: { v4: r2.v4, v6: r2.v6 }, hostProfileOk: true });
    assert.deepEqual(refreshed.activeFamilies, ["v4"]);
    assert.deepEqual(refreshed.firewalledFamilies, ["v6"]);
    assert.ok(refreshed.firewalledReason.includes("v6"));
  } finally {
    await closeServer(mockI2p);
  }
});

test("§11.7 & §11.8: live HTTP Exit Notice server + live external spot audit (pass and fail)", async () => {
  const { portd, keys } = makeTempPortd();
  portd.setDispositions({ passive: true, active: true, miner: false });

  // Mock reachable I2P transport TCP listener
  const mockI2pTransport = net.createServer((sock) => sock.end());
  const i2pPort = await listenServer(mockI2pTransport);

  portd.configurePublicExit({
    families: ["v4"],
    i2pPort,
    i2pReachability: { v4: true, v6: false },
    abuseContact: "abuse@example.org",
    organization: "Test Exit Org",
    checkboxConfirmed: true,
    typedConfirmation: PUBLIC_EXIT_CONFIRMATION,
  });

  const noticeServer = createNoticeServer({ portd, host: "127.0.0.1", port: 0 });
  const { port: noticePort } = await noticeServer.start();
  try {
    const check = await checkNoticeEndpoint({
      host: "127.0.0.1",
      port: noticePort,
      abuseContact: "abuse@example.org",
      allowedPorts: [80, 443],
    });
    assert.equal(check.ok, true);
    assert.equal(check.statusCode, 200);
    assert.ok(check.text.includes("Test Exit Org"));

    const aud = ed25519.keygen();
    const passAudit = await runExternalSpotAudit({
      targetHost: "127.0.0.1",
      noticePort,
      i2pPort,
      abuseContact: "abuse@example.org",
      auditorSecret: aud.secretKey,
      auditorPub: bytesToHex(aud.publicKey),
      K_node: keys.edPub,
    });
    assert.equal(verifyExitAudit(passAudit.audit), true);
    assert.equal(passAudit.audit.result.passed, true);
    assert.equal(passAudit.details.i2pTransportOk, true);
    assert.equal(passAudit.details.noticeOk, true);

    // Close I2P transport -> external spot audit detects failure!
    await closeServer(mockI2pTransport);
    const failAudit = await runExternalSpotAudit({
      targetHost: "127.0.0.1",
      noticePort,
      i2pPort,
      abuseContact: "abuse@example.org",
      auditorSecret: aud.secretKey,
      auditorPub: bytesToHex(aud.publicKey),
      K_node: keys.edPub,
    });
    assert.equal(verifyExitAudit(failAudit.audit), true);
    assert.equal(failAudit.audit.result.passed, false);
    assert.equal(failAudit.details.i2pTransportOk, false);
  } finally {
    await noticeServer.stop();
    if (mockI2pTransport.listening) await closeServer(mockI2pTransport);
  }
});

test("§11.2, §11.5 & §8.5: live ExitRelayEngine TCP forwarding (Private + Public + RLN slashing) and SamTunnelManager", async () => {
  // Real local TCP echo server standing in for an external target service
  const echoSrv = net.createServer((sock) => {
    sock.on("data", (chunk) => sock.write(Buffer.concat([Buffer.from("ECHO:"), chunk])));
  });
  const echoPort = await listenServer(echoSrv);

  const { portd, owner, netId } = makeTempPortd();
  portd.setDispositions({ passive: true, active: true, miner: false });

  // Configure Private Exit allowing ONLY 127.0.0.1:<echoPort>
  const priv = portd.configurePrivateExit({
    checkboxConfirmed: true,
    policy: { mode: "listed", listedHosts: [`127.0.0.1:${echoPort}`] },
  });

  const m1 = createRlnMember();
  const rlnTree = buildRlnMemberTree([m1.commitment]);
  const relay = new ExitRelayEngine({ portd, rlnRoot: () => rlnTree.root, allowLoopbackForTest: true });

  // Helper: connect a real duplex socket pair to ExitRelayEngine
  const relayGate = net.createServer((sock) => {
    let buf = Buffer.alloc(0);
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const nl = buf.indexOf(10);
      if (nl < 0) return;
      sock.off("data", onData);
      const firstLine = buf.subarray(0, nl).toString("utf8").trim();
      const rest = buf.subarray(nl + 1);
      relay.handleCircuit(firstLine, sock, rest);
    };
    sock.on("data", onData);
  });
  const gatePort = await listenServer(relayGate);

  const sendLineAndRead = (line, sendPayload = "") =>
    new Promise((resolve, reject) => {
      const sock = net.connect({ host: "127.0.0.1", port: gatePort });
      let out = "";
      let sent = false;
      sock.once("connect", () => sock.write(`${line}\n`));
      sock.on("data", (chunk) => {
        out += chunk.toString("utf8");
        if (!sent && sendPayload && out.includes("FT1 exit-connected")) {
          sent = true;
          sock.write(sendPayload);
        } else if (out.includes("ECHO:") || out.includes("FT1 exit-refused")) {
          sock.destroy();
          resolve(out);
        }
      });
      sock.on("end", () => resolve(out));
      sock.on("error", reject);
    });

  try {
    // 1. Private exit: owner-certified container connects and relays live bytes!
    const myNode = ed25519.keygen();
    const myCert = certifyNode(owner.secretKey, netId, bytesToHex(myNode.publicKey));
    const helloOk = makePrivateExitHello({
      nodeSecret: myNode.secretKey,
      cert: myCert,
      networkId: netId,
      D_px: priv.D_px,
      epoch: epochOf(),
      round: roundOf(),
    });
    const privReply = await sendLineAndRead(
      `FT1 exit-priv ${JSON.stringify({ hello: helloOk, begin: { host: "127.0.0.1", port: echoPort } })}`,
      "HELLO-PRIV",
    );
    assert.ok(privReply.includes("FT1 exit-connected"));
    assert.ok(privReply.includes("ECHO:HELLO-PRIV"));

    // 2. Private exit: stranger refused BEFORE any BEGIN!
    const stranger = ed25519.keygen();
    const strangerCert = certifyNode(stranger.secretKey, netId, bytesToHex(stranger.publicKey));
    const helloBad = makePrivateExitHello({
      nodeSecret: stranger.secretKey,
      cert: strangerCert,
      networkId: netId,
      D_px: priv.D_px,
      epoch: epochOf(),
      round: roundOf(),
    });
    const strangerReply = await sendLineAndRead(
      `FT1 exit-priv ${JSON.stringify({ hello: helloBad, begin: { host: "127.0.0.1", port: echoPort } })}`,
    );
    assert.ok(strangerReply.includes("FT1 exit-refused"));

    // 3. Switch to Public Exit with allowPorts including echoPort
    portd.disableExit();
    portd.configurePublicExit({
      families: ["v4"],
      i2pPort: 14567,
      i2pReachability: { v4: true, v6: false },
      abuseContact: "abuse@example.org",
      policy: { portClass: "web", allowPorts: [80, 443, echoPort] },
      checkboxConfirmed: true,
      typedConfirmation: PUBLIC_EXIT_CONFIRMATION,
    });

    const adm1 = makeRlnAdmission({
      a0Hex: m1.a0Hex,
      memberProof: rlnTree.proof(0),
      root: rlnTree.root,
      e: 10,
      j: 0,
      xHex: bytesToHex(randomBytes(32)),
    });
    const pubReply = await sendLineAndRead(
      `FT1 exit-pub ${JSON.stringify({ rln: adm1, begin: { host: "127.0.0.1", port: echoPort } })}`,
      "HELLO-PUB",
    );
    assert.ok(pubReply.includes("FT1 exit-connected"));
    assert.ok(pubReply.includes("ECHO:HELLO-PUB"));

    // 4. Double-use of same (e, j) is slashed live and member ejected!
    const admSlash = makeRlnAdmission({
      a0Hex: m1.a0Hex,
      memberProof: rlnTree.proof(0),
      root: rlnTree.root,
      e: 10,
      j: 0,
      xHex: bytesToHex(randomBytes(32)),
    });
    const slashReply = await sendLineAndRead(
      `FT1 exit-pub ${JSON.stringify({ rln: admSlash, begin: { host: "127.0.0.1", port: echoPort } })}`,
    );
    assert.ok(slashReply.includes("rln-slashed"));
    assert.equal(relay.rlnEjected.has(m1.commitment), true);

    // 5. SamTunnelManager pipes inbound stream to local target & rotates cleanly
    const mgr = new SamTunnelManager({ overlapMs: 50 });
    await mgr.openTunnel({ key: "web:site", sessionId: "s1", dest: "dest1.b32.i2p", targetPort: echoPort });
    const tunProxy = net.createServer((sock) => mgr.pipeInbound("web:site", sock));
    const tunPort = await listenServer(tunProxy);
    const tunOut = await new Promise((resolve, reject) => {
      const c = net.connect({ host: "127.0.0.1", port: tunPort });
      c.once("connect", () => c.write("TUNNEL-OK"));
      c.once("data", (d) => {
        c.destroy();
        resolve(d.toString("utf8"));
      });
      c.on("error", reject);
    });
    assert.equal(tunOut, "ECHO:TUNNEL-OK");
    await mgr.rotateTunnel({ oldKey: "web:site", newKey: "web:site:r2", newSessionId: "s2", newDest: "dest2.b32.i2p", targetPort: echoPort });
    assert.ok(mgr.tunnels.has("web:site:r2"));
    await closeServer(tunProxy);
  } finally {
    relay.closeAll();
    await closeServer(relayGate);
    await closeServer(echoSrv);
  }
});

test("§4 & §7: live bidirectional 3DH + 514 B WFQ LinkChannel over TCP and sandboxed WebAssembly compute runner", async () => {
  const netId = bytesToHex(randomBytes(32));
  const a = ed25519.keygen();
  const b = ed25519.keygen();
  const destB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.b32.i2p";
  const receivedB = [];

  const srv = net.createServer(async (sock) => {
    await acceptLinkChannel({
      socket: sock,
      edSecretB: b.secretKey,
      edPubB: bytesToHex(b.publicKey),
      networkId: netId,
      epoch: 10,
      round: 50,
      destB,
      dispositions: { passive: true, active: false, miner: false },
      onCell: (item) => receivedB.push(item),
    });
  });
  const port = await listenServer(srv);
  try {
    const cliSock = net.connect({ host: "127.0.0.1", port });
    await new Promise((r) => cliSock.once("connect", r));
    const chanA = await connectLinkChannel({
      socket: cliSock,
      edSecretA: a.secretKey,
      edPubA: bytesToHex(a.publicKey),
      expectedEdPubB: bytesToHex(b.publicKey),
      networkId: netId,
      epoch: 10,
      round: 50,
      destB,
      dispositions: { passive: false, active: true, miner: false },
    });
    chanA.scheduler.coverEnabled = true;
    chanA.scheduler.coverTarget = 4;
    const payloadCell = randomBytes(512);
    chanA.sendCell(CHANNEL_CLASSES.SERVICE, payloadCell);
    const sentCount = chanA.flush(4); // 1 real cell + 3 class-5 cover cells
    assert.equal(sentCount, 4);

    await new Promise((r) => setTimeout(r, 100));
    // Receiver B decrypts tags, drops the 3 class-5 cover cells, and delivers the 1 real SERVICE cell!
    assert.equal(receivedB.length, 1);
    assert.equal(receivedB[0].cls, CHANNEL_CLASSES.SERVICE);
    assert.deepEqual(receivedB[0].cell, payloadCell);
    cliSock.destroy();
  } finally {
    await closeServer(srv);
  }

  // Real minimal WebAssembly binary exporting `run(a: i32, b: i32) -> i32 { return a + b; }`
  const wasmAdd = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
    0x03, 0x02, 0x01, 0x00,
    0x07, 0x07, 0x01, 0x03, 0x72, 0x75, 0x6e, 0x00, 0x00,
    0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b,
  ]);
  const jid = bytesToHex(randomBytes(32));
  const job = await runDeterministicWasmJob({ wasmBytes: wasmAdd, fn: "run", args: [19, 23], jid, nodeSecret: a.secretKey });
  assert.equal(job.rawResult, 42);
  assert.equal(verifyComputeResult(job.signed, bytesToHex(a.publicKey)), true);
});
