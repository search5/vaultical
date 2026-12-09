import assert from "node:assert/strict";
import test from "node:test";

import {
  buildProxyUrl,
  buildSkillExecuteUrl,
  executeSkillCall,
  listProjectResources
} from "./agent-vault-ce-cli.mjs";

test("buildProxyUrl builds encoded v4 transparent proxy URL", () => {
  assert.equal(
    buildProxyUrl("http://localhost:8088/", "openai-prod", "/v1/chat/completions"),
    "http://localhost:8088/api/v4/ce/agent-vault/proxy/openai-prod/v1/chat/completions"
  );
  assert.equal(
    buildProxyUrl("https://vault.example.com", "github api", "repos/org/repo"),
    "https://vault.example.com/api/v4/ce/agent-vault/proxy/github%20api/repos/org/repo"
  );
});

test("buildSkillExecuteUrl builds encoded v4 skill execute URL", () => {
  assert.equal(
    buildSkillExecuteUrl("http://localhost:8088/", "db-login"),
    "http://localhost:8088/api/v4/ce/agent-vault/proxy/skills/db-login/execute"
  );
});

test("executeSkillCall and listProjectResources talk to v4 CE endpoints", async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init = {}) => {
    calls.push({ url: String(url), method: init.method || "GET", headers: init.headers });
    const makeRes = (data) => ({
      ok: true,
      status: 200,
      text: async () => JSON.stringify(data)
    });
    if (String(url).endsWith("/api/v4/ce/agent-vault/proxy/skills/db-login/execute")) {
      return makeRes({ status: 200, skillName: "db-login", body: "{\"ok\":true}" });
    }
    if (String(url).endsWith("/api/v4/ce/agent-vault/projects/p1/credentials")) {
      return makeRes({ credentials: [{ slug: "svc-a" }] });
    }
    if (String(url).endsWith("/api/v4/ce/agent-vault/projects/p1/access-bundles")) {
      return makeRes({ accessBundles: [{ name: "bundle-a" }] });
    }
    if (String(url).endsWith("/api/v4/ce/agent-vault/projects/p1/skills")) {
      return makeRes({ skills: [{ name: "db-login" }] });
    }
    return { ok: false, status: 404, text: async () => "{\"message\":\"not found\"}" };
  };

  try {
    const skillRes = await executeSkillCall({
      baseUrl: "http://localhost:8088",
      sessionToken: "av_sess_demo",
      skillName: "db-login",
      args: { env: "prod" }
    });
    assert.equal(skillRes.status, 200);
    assert.equal(skillRes.skillName, "db-login");

    const listRes = await listProjectResources({
      baseUrl: "http://localhost:8088",
      token: "jwt-demo",
      projectId: "p1"
    });
    assert.equal(listRes.credentials.length, 1);
    assert.equal(listRes.accessBundles.length, 1);
    assert.equal(listRes.skills.length, 1);
    assert.equal(calls.length, 4);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
