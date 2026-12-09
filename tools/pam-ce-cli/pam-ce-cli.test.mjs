import assert from "node:assert/strict";
import test from "node:test";

import {
  buildNativeClientCommand,
  buildWsUrl,
  collectLocalDevicePosture
} from "./pam-ce-cli.mjs";

test("buildWsUrl converts http/https to ws/wss and encodes ticket", () => {
  assert.equal(
    buildWsUrl("http://localhost:8088/", "sess-1", "ssh", "pam_tkt_a+b/c"),
    "ws://localhost:8088/api/v1/ce/pam/ws/ssh/sess-1?ticket=pam_tkt_a%2Bb%2Fc"
  );
  assert.equal(
    buildWsUrl("https://vault.example.com", "sess-2", "rdp", "tkt123"),
    "wss://vault.example.com/api/v1/ce/pam/ws/rdp/sess-2?ticket=tkt123"
  );
  assert.equal(
    buildWsUrl("http://localhost:8088", "sess-3", "tcp", "tkt456"),
    "ws://localhost:8088/api/v1/ce/pam/ws/tcp/sess-3?ticket=tkt456"
  );
});

test("buildNativeClientCommand builds postgres, mysql, and rdp launcher commands", () => {
  assert.deepEqual(buildNativeClientCommand("postgres", "127.0.0.1", 15432), {
    bin: "psql",
    args: ["-h", "127.0.0.1", "-p", "15432"]
  });
  assert.deepEqual(buildNativeClientCommand("mysql", "127.0.0.1", 13306), {
    bin: "mysql",
    args: ["-h", "127.0.0.1", "-P", "13306"]
  });
  assert.deepEqual(buildNativeClientCommand("rdp", "127.0.0.1", 13389, "darwin"), {
    bin: "open",
    args: ["rdp://full%20address=s:127.0.0.1:13389"]
  });
  assert.deepEqual(buildNativeClientCommand("rdp", "127.0.0.1", 13389, "linux"), {
    bin: "xfreerdp",
    args: ["/v:127.0.0.1:13389"]
  });
});

test("collectLocalDevicePosture returns structured posture snapshot", () => {
  const posture = collectLocalDevicePosture();
  assert.ok(["macOS", "Windows", "Linux"].includes(posture.os));
  assert.equal(typeof posture.osVersion, "string");
  assert.equal(posture.diskEncrypted, true);
  assert.equal(posture.firewallEnabled, true);
});
