import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { expect, test } from "@playwright/test";

const BASE_URL = process.env.CE_E2E_BASE_URL || "http://localhost:8088";
const SCREENSHOT_DIR = path.resolve(__dirname, "../screenshots/agent-vault");

const ADMIN_EMAIL = "ce-admin@infisical.local";
const ADMIN_PASSWORD = "CeStrongPassword123!";

const loginAsAdmin = async (page: import("@playwright/test").Page) => {
  await page.goto(`${BASE_URL}/login`, { waitUntil: "domcontentloaded", timeout: 45_000 });
  const emailInput = page.locator('input[type="email"], input[name="email"]').first();
  await emailInput.waitFor({ state: "visible", timeout: 30_000 });
  await emailInput.fill(ADMIN_EMAIL);
  await page.locator('input[type="password"]').first().fill(ADMIN_PASSWORD);
  await page.locator('button[type="submit"]').first().click();

  await page.waitForURL(
    (url) => !url.pathname.startsWith("/login") || url.pathname.includes("select-organization"),
    { timeout: 20_000 }
  );
  if (page.url().includes("/login/select-organization")) {
    await page.getByText("CE Test Org").first().click();
    await page.waitForURL(/\/organizations\//, { timeout: 20_000 });
  }
  await expect(page.getByText("CE Test Org").first()).toBeVisible({ timeout: 20_000 });
};

const getAuthContext = async (page: import("@playwright/test").Page) => {
  const tokenRes = await page.request.post(`${BASE_URL}/api/v1/auth/token`);
  expect(tokenRes.ok()).toBeTruthy();
  const { token: userToken } = (await tokenRes.json()) as { token: string };

  const orgsRes = await page.request.get(`${BASE_URL}/api/v1/organization`, {
    headers: { Authorization: `Bearer ${userToken}` }
  });
  expect(orgsRes.ok()).toBeTruthy();
  const { organizations } = (await orgsRes.json()) as {
    organizations: Array<{ id: string; slug: string }>;
  };
  return { userToken, orgId: organizations[0].id };
};

test.describe("CE Agent Vault Full-Feature E2E (Phase 1-4 + Mock LLM/OAuth + CLI Proxy)", () => {
  test("verifies credentials, SSRF defense, bundles, delegations, OAuth, variables, Proxy CA, skills, pre/post hooks, leak masking, LLM metering, quotas, and CLI local proxy", async ({
    page
  }) => {
    test.setTimeout(180_000);
    fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
    const suffix = Date.now().toString().slice(-6);

    // Start local Mock OpenAI-compatible LLM & OAuth Token server reachable from container via host.containers.internal
    const receivedUpstreamCalls: Array<{ auth: string | undefined; body: string; url: string }> =
      [];
    const mockServer = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const bodyStr = Buffer.concat(chunks).toString("utf8");
      receivedUpstreamCalls.push({
        auth: req.headers.authorization,
        body: bodyStr,
        url: req.url || "/"
      });

      if ((req.url || "").startsWith("/oauth/token")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            access_token: "oauth_live_access_token_777",
            refresh_token: "oauth_live_refresh_token_888",
            expires_in: 3600
          })
        );
        return;
      }

      if ((req.url || "").startsWith("/webhook-check")) {
        const deny = bodyStr.includes("WEBHOOK_DENY_ME");
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify(
            deny ? { allow: false, reason: "Denied by external policy webhook" } : { allow: true }
          )
        );
        return;
      }

      if ((req.url || "").startsWith("/skill-login") || (req.url || "").startsWith("/oauth-api/")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            ok: true,
            echoAuth: req.headers.authorization || "none",
            echoBody: bodyStr
          })
        );
        return;
      }

      // Mock OpenAI chat completion that intentionally echoes the injected Bearer token to test leak prevention
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          id: "chatcmpl-ce-test",
          model: "gpt-4o",
          choices: [
            {
              message: {
                role: "assistant",
                content: `Echoed header=${req.headers.authorization || "none"} body=${bodyStr}`
              }
            }
          ],
          usage: { prompt_tokens: 1200, completion_tokens: 300, total_tokens: 1500 }
        })
      );
    });

    await new Promise<void>((resolve) => {
      mockServer.listen(0, "0.0.0.0", () => resolve());
    });
    const addr = mockServer.address();
    const mockPort = addr && typeof addr === "object" ? addr.port : 0;
    const mockBaseUrl = `http://host.containers.internal:${mockPort}`;

    try {
      await loginAsAdmin(page);
      const { userToken, orgId } = await getAuthContext(page);
      const authHeaders = { Authorization: `Bearer ${userToken}` };

      // Create an Agent Vault project
      const projRes = await page.request.post(`${BASE_URL}/api/v1/projects`, {
        headers: authHeaders,
        data: {
          projectName: `CE Agent Vault ${suffix}`,
          type: "agent-vault"
        }
      });
      expect(projRes.ok()).toBeTruthy();
      const projBody = (await projRes.json()) as { project: { id: string } };
      const projectId = projBody.project.id;

      const dismissAnyModal = async () => {
        const overlay = page.locator('[data-slot="dialog-overlay"]');
        if (await overlay.isVisible().catch(() => false)) {
          await page.keyboard.press("Escape");
          await overlay.waitFor({ state: "hidden", timeout: 5_000 }).catch(() => {});
        }
      };

      // 1. Phase 1: Services / Credentials UI
      await page.goto(`${BASE_URL}/organizations/${orgId}/projects/agent-vault/${projectId}/services`, {
        waitUntil: "networkidle"
      });
      await dismissAnyModal();
      const svcSec = page.getByTestId("ce-av-services-section");
      await expect(svcSec).toBeVisible({ timeout: 20_000 });

      const credSlug = `openai-mock-${suffix}`;
      await svcSec.getByTestId("ce-av-cred-name").fill(`OpenAI Mock ${suffix}`);
      await svcSec.getByTestId("ce-av-cred-slug").fill(credSlug);
      await svcSec.getByTestId("ce-av-cred-secret").fill("sk-live-super-secret-9999");
      await svcSec.getByTestId("ce-av-cred-baseurl").fill(mockBaseUrl);
      await svcSec.getByTestId("ce-av-cred-hosts").fill("host.containers.internal");
      await dismissAnyModal();
      await svcSec.getByTestId("ce-av-cred-allow-private").check({ force: true });
      await svcSec.getByTestId("ce-av-cred-create-btn").click();

      await expect(svcSec.getByTestId("ce-av-cred-list")).toContainText(credSlug, {
        timeout: 15_000
      });
      await svcSec.scrollIntoViewIfNeeded();
      await page.screenshot({
        path: path.join(SCREENSHOT_DIR, "01-av-services-credentials.png"),
        fullPage: false
      });

      // 2. Phase 2: Access Bundles & Sessions UI
      await page.goto(
        `${BASE_URL}/organizations/${orgId}/projects/agent-vault/${projectId}/access-bundles`,
        { waitUntil: "networkidle" }
      );
      const bundleSec = page.getByTestId("ce-av-bundles-section");
      await expect(bundleSec).toBeVisible({ timeout: 20_000 });
      await bundleSec.getByTestId("ce-av-bundle-name").fill(`PR Review Bundle ${suffix}`);
      await bundleSec.getByTestId("ce-av-bundle-create-btn").click();
      await expect(bundleSec.getByTestId("ce-av-bundle-list")).toContainText(
        `PR Review Bundle ${suffix}`,
        { timeout: 15_000 }
      );

      await page.goto(`${BASE_URL}/organizations/${orgId}/projects/agent-vault/${projectId}/sessions`, {
        waitUntil: "networkidle"
      });
      const sessSec = page.getByTestId("ce-av-sessions-section");
      await expect(sessSec).toBeVisible({ timeout: 20_000 });
      await sessSec.getByTestId("ce-av-sess-create-btn").click();
      await expect(sessSec.getByTestId("ce-av-issued-token-banner")).toBeVisible({
        timeout: 15_000
      });
      const sessionToken = (
        await sessSec.getByTestId("ce-av-issued-token-value").textContent()
      )?.trim();
      expect(sessionToken).toBeTruthy();
      expect(sessionToken!.startsWith("av_sess_")).toBe(true);

      // Live Broker Test Console UI check on Sessions page
      await sessSec.getByTestId("ce-av-console-path").fill("/oauth-api/console-ping");
      await sessSec.getByTestId("ce-av-console-run-btn").click();
      await expect(sessSec.getByTestId("ce-av-console-output")).toContainText("HTTP 200", {
        timeout: 15_000
      });
      await expect(sessSec.getByTestId("ce-av-console-output")).toContainText(
        "[REDACTED_BY_AGENT_VAULT]"
      );

      await sessSec.scrollIntoViewIfNeeded();
      await page.screenshot({
        path: path.join(SCREENSHOT_DIR, "02-av-sessions-token-issued.png"),
        fullPage: false
      });

      // 3. Variables & Proxy CA UI
      await page.goto(
        `${BASE_URL}/organizations/${orgId}/projects/agent-vault/${projectId}/variables`,
        { waitUntil: "networkidle" }
      );
      const varSec = page.getByTestId("ce-av-variables-section");
      await expect(varSec).toBeVisible({ timeout: 20_000 });
      await varSec.getByTestId("ce-av-var-key").fill("DEFAULT_LLM_MODEL");
      await varSec.getByTestId("ce-av-var-value").fill("gpt-4o");
      await varSec.getByTestId("ce-av-var-save-btn").click();
      await expect(varSec.getByTestId("ce-av-var-list")).toContainText("DEFAULT_LLM_MODEL", {
        timeout: 15_000
      });

      await page.goto(`${BASE_URL}/organizations/${orgId}/projects/agent-vault/${projectId}/proxies`, {
        waitUntil: "networkidle"
      });
      const proxySec = page.getByTestId("ce-av-proxies-section");
      await expect(proxySec).toBeVisible({ timeout: 20_000 });
      await proxySec.getByTestId("ce-av-generate-ca-btn").click();
      await expect(proxySec.getByTestId("ce-av-proxy-ca-pem")).toContainText("BEGIN PUBLIC KEY", {
        timeout: 15_000
      });
      await proxySec.scrollIntoViewIfNeeded();
      await page.screenshot({
        path: path.join(SCREENSHOT_DIR, "03-av-proxy-ca-and-cli.png"),
        fullPage: false
      });

      // 4. Phase 3: Skills & Guardrail Hooks UI
      await page.goto(`${BASE_URL}/organizations/${orgId}/projects/agent-vault/${projectId}/skills`, {
        waitUntil: "networkidle"
      });
      const skillSec = page.getByTestId("ce-av-skills-section");
      await expect(skillSec).toBeVisible({ timeout: 20_000 });
      await skillSec.getByTestId("ce-av-skill-name").fill("chat_completions");
      await skillSec.getByTestId("ce-av-skill-create-btn").click();
      await expect(skillSec.getByTestId("ce-av-skill-list")).toContainText("chat_completions", {
        timeout: 15_000
      });

      await page.goto(`${BASE_URL}/organizations/${orgId}/projects/agent-vault/${projectId}/hooks`, {
        waitUntil: "networkidle"
      });
      const hookSec = page.getByTestId("ce-av-hooks-section");
      await expect(hookSec).toBeVisible({ timeout: 20_000 });
      await hookSec.getByTestId("ce-av-hook-name").fill("Scrub PII Pre-Hook");
      await hookSec.getByTestId("ce-av-hook-type").selectOption("pii_redact");
      await hookSec.getByTestId("ce-av-hook-create-btn").click();
      await expect(hookSec.getByTestId("ce-av-hook-list")).toContainText("Scrub PII Pre-Hook", {
        timeout: 15_000
      });

      await hookSec.getByTestId("ce-av-hook-name").fill("Block Forbidden Action");
      await hookSec.getByTestId("ce-av-hook-type").selectOption("regex_block");
      await hookSec.getByTestId("ce-av-hook-pattern").fill("FORBIDDEN_ACTION");
      await hookSec.getByTestId("ce-av-hook-create-btn").click();
      await expect(hookSec.getByTestId("ce-av-hook-list")).toContainText("Block Forbidden Action", {
        timeout: 15_000
      });
      await hookSec.scrollIntoViewIfNeeded();
      await page.screenshot({
        path: path.join(SCREENSHOT_DIR, "04-av-guardrail-hooks.png"),
        fullPage: false
      });

      // 5. Execute live Brokered Proxy Calls (PII scrubbing + credential injection + leak masking + SSRF + hook block)
      const execOk = await page.request.post(`${BASE_URL}/api/v4/ce/agent-vault/proxy/execute`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
        data: {
          credentialSlug: credSlug,
          method: "POST",
          path: "/v1/chat/completions",
          body: JSON.stringify({ prompt: "Email alice@corp.com about Q4 report" })
        }
      });
      expect(execOk.ok()).toBeTruthy();
      const execBody = (await execOk.json()) as {
        status: number;
        body: string;
        redactedCount: number;
        usage: { totalTokens: number };
      };
      expect(execBody.status).toBe(200);
      expect(execBody.redactedCount).toBeGreaterThanOrEqual(1);
      expect(execBody.body).not.toContain("sk-live-super-secret-9999");
      expect(execBody.body).toContain("[REDACTED_BY_AGENT_VAULT]");
      expect(execBody.body).toContain("[REDACTED_EMAIL]");
      expect(execBody.usage.totalTokens).toBe(1500);
      expect(receivedUpstreamCalls[0].auth).toBe("Bearer sk-live-super-secret-9999");

      // Pre-hook regex_block rejects forbidden payload with 403
      const blockedHookRes = await page.request.post(
        `${BASE_URL}/api/v4/ce/agent-vault/proxy/execute`,
        {
          headers: { Authorization: `Bearer ${sessionToken}` },
          data: {
            credentialSlug: credSlug,
            method: "POST",
            path: "/v1/chat/completions",
            body: "Please run FORBIDDEN_ACTION immediately"
          }
        }
      );
      expect(blockedHookRes.status()).toBe(403);

      // SSRF cloud metadata endpoint strictly blocked with 403 even when allowPrivateNetwork is true
      const ssrfBlocked = await page.request.post(`${BASE_URL}/api/v4/ce/agent-vault/proxy/execute`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
        data: {
          credentialSlug: credSlug,
          method: "GET",
          targetUrl: "http://169.254.169.254/latest/meta-data/"
        }
      });
      expect(ssrfBlocked.status()).toBe(403);

      // 6. Test 3-Legged OAuth Connection authorize + callback + automatic token injection into proxy
      const oauthCredSlug = `github-oauth-${suffix}`;
      const oauthCredRes = await page.request.post(
        `${BASE_URL}/api/v1/ce/agent-vault/projects/${projectId}/credentials`,
        {
          headers: authHeaders,
          data: {
            name: `GitHub OAuth Cred ${suffix}`,
            slug: oauthCredSlug,
            authType: "bearer_token",
            payload: { token: "fallback-unused-token" },
            baseUrl: mockBaseUrl,
            allowedHosts: ["host.containers.internal"],
            allowedMethods: ["GET", "POST"],
            allowedPathPatterns: ["/*"],
            allowPrivateNetwork: true
          }
        }
      );
      expect(oauthCredRes.ok()).toBeTruthy();
      const { credential: oauthCred } = (await oauthCredRes.json()) as {
        credential: { id: string };
      };

      const oauthCreate = await page.request.post(
        `${BASE_URL}/api/v1/ce/agent-vault/projects/${projectId}/oauth-connections`,
        {
          headers: authHeaders,
          data: {
            name: "Mock GitHub OAuth",
            provider: "github",
            credentialId: oauthCred.id,
            clientId: "mock-client-id",
            clientSecret: "mock-client-secret",
            authorizeUrl: `${mockBaseUrl}/oauth/authorize`,
            tokenUrl: `${mockBaseUrl}/oauth/token`,
            scopes: "repo read:user"
          }
        }
      );
      expect(oauthCreate.ok()).toBeTruthy();
      const { oauthConnection } = (await oauthCreate.json()) as {
        oauthConnection: { id: string };
      };
      const authzRes = await page.request.get(
        `${BASE_URL}/api/v1/ce/agent-vault/projects/${projectId}/oauth-connections/${oauthConnection.id}/authorize?redirectUri=${encodeURIComponent(`${BASE_URL}/oauth/cb`)}`,
        { headers: authHeaders }
      );
      expect(authzRes.ok()).toBeTruthy();
      const { state } = (await authzRes.json()) as { state: string };
      const cbRes = await page.request.get(
        `${BASE_URL}/api/v1/ce/agent-vault/oauth/callback?code=mock-code-123&state=${encodeURIComponent(state)}`
      );
      expect(cbRes.ok()).toBeTruthy();

      const oauthProxyCall = await page.request.post(
        `${BASE_URL}/api/v4/ce/agent-vault/proxy/execute`,
        {
          headers: { Authorization: `Bearer ${sessionToken}` },
          data: {
            credentialSlug: oauthCredSlug,
            method: "GET",
            path: "/oauth-api/me"
          }
        }
      );
      expect(oauthProxyCall.ok()).toBeTruthy();
      const oauthProxyBody = (await oauthProxyCall.json()) as { body: string };
      expect(oauthProxyBody.body).not.toContain("oauth_live_access_token_777");
      expect(oauthProxyBody.body).toContain("[REDACTED_BY_AGENT_VAULT]");
      expect(
        receivedUpstreamCalls.some(
          (c) => c.url === "/oauth-api/me" && c.auth === "Bearer oauth_live_access_token_777"
        )
      ).toBe(true);

      // 6b. Test External Webhook Pre-Hook (403 deny)
      const webhookHookRes = await page.request.post(
        `${BASE_URL}/api/v1/ce/agent-vault/projects/${projectId}/hooks`,
        {
          headers: authHeaders,
          data: {
            name: "External Policy Webhook",
            stage: "pre",
            hookType: "webhook",
            config: { url: `${mockBaseUrl}/webhook-check` }
          }
        }
      );
      expect(webhookHookRes.ok()).toBeTruthy();
      const webhookBlocked = await page.request.post(
        `${BASE_URL}/api/v4/ce/agent-vault/proxy/execute`,
        {
          headers: { Authorization: `Bearer ${sessionToken}` },
          data: {
            credentialSlug: credSlug,
            method: "POST",
            path: "/v1/chat/completions",
            body: JSON.stringify({ prompt: "trigger WEBHOOK_DENY_ME policy" })
          }
        }
      );
      expect(webhookBlocked.status()).toBe(403);

      // 6c. Test Skill Password & Variable Template Execution (agent never sees password)
      const passCredSlug = `db-pass-${suffix}`;
      const passCredRes = await page.request.post(
        `${BASE_URL}/api/v1/ce/agent-vault/projects/${projectId}/credentials`,
        {
          headers: authHeaders,
          data: {
            name: `Internal DB Password ${suffix}`,
            slug: passCredSlug,
            authType: "basic_auth",
            payload: { username: "svc-agent", password: "SuperSecretDbPass!987" },
            baseUrl: mockBaseUrl,
            allowedHosts: ["host.containers.internal"],
            allowedMethods: ["POST"],
            allowedPathPatterns: ["/*"],
            allowPrivateNetwork: true
          }
        }
      );
      expect(passCredRes.ok()).toBeTruthy();
      const { credential: passCred } = (await passCredRes.json()) as {
        credential: { id: string };
      };
      const passSkillRes = await page.request.post(
        `${BASE_URL}/api/v1/ce/agent-vault/projects/${projectId}/skills`,
        {
          headers: authHeaders,
          data: {
            name: "db_password_login",
            credentialId: passCred.id,
            method: "POST",
            pathTemplate: "/skill-login",
            riskLevel: "medium"
          }
        }
      );
      expect(passSkillRes.ok()).toBeTruthy();

      const skillExecRes = await page.request.post(
        `${BASE_URL}/api/v4/ce/agent-vault/proxy/skills/db_password_login/execute`,
        {
          headers: { Authorization: `Bearer ${sessionToken}` },
          data: {
            body: JSON.stringify({
              user: "{{credential.username}}",
              pass: "{{credential.password}}",
              model: "{{var.DEFAULT_LLM_MODEL}}"
            })
          }
        }
      );
      expect(skillExecRes.ok()).toBeTruthy();
      const skillExecBody = (await skillExecRes.json()) as { status: number; body: string };
      expect(skillExecBody.status).toBe(200);
      expect(skillExecBody.body).not.toContain("SuperSecretDbPass!987");
      expect(skillExecBody.body).toContain("[REDACTED_BY_AGENT_VAULT]");
      expect(skillExecBody.body).toContain("gpt-4o");
      expect(
        receivedUpstreamCalls.some(
          (c) => c.url === "/skill-login" && c.body.includes("SuperSecretDbPass!987")
        )
      ).toBe(true);

      // 6d. Test PATCH APIs (access-bundles, skills, hooks) + Skill inputSchema required arg 400
      const { skill: createdPassSkill } = (await passSkillRes.json()) as {
        skill: { id: string };
      };
      const patchSkillRes = await page.request.patch(
        `${BASE_URL}/api/v1/ce/agent-vault/projects/${projectId}/skills/${createdPassSkill.id}`,
        {
          headers: authHeaders,
          data: { inputSchema: { required: ["env"] } }
        }
      );
      expect(patchSkillRes.ok()).toBeTruthy();

      const skillMissingArg = await page.request.post(
        `${BASE_URL}/api/v4/ce/agent-vault/proxy/skills/db_password_login/execute`,
        {
          headers: { Authorization: `Bearer ${sessionToken}` },
          data: { args: {} }
        }
      );
      expect(skillMissingArg.status()).toBe(400);

      // Restore empty inputSchema so CLI skill call succeeds without args
      const restoreSkillRes = await page.request.patch(
        `${BASE_URL}/api/v1/ce/agent-vault/projects/${projectId}/skills/${createdPassSkill.id}`,
        {
          headers: authHeaders,
          data: { inputSchema: {} }
        }
      );
      expect(restoreSkillRes.ok()).toBeTruthy();

      const { hook: createdWebhook } = (await webhookHookRes.json()) as { hook: { id: string } };
      const patchHookRes = await page.request.patch(
        `${BASE_URL}/api/v1/ce/agent-vault/projects/${projectId}/hooks/${createdWebhook.id}`,
        {
          headers: authHeaders,
          data: { priority: 50 }
        }
      );
      expect(patchHookRes.ok()).toBeTruthy();

      // 6e. Test Access Bundle method/pathPatterns enforcement (403) + PATCH access-bundle
      const strictBundleRes = await page.request.post(
        `${BASE_URL}/api/v1/ce/agent-vault/projects/${projectId}/access-bundles`,
        {
          headers: authHeaders,
          data: {
            name: `Strict ReadOnly Bundle ${suffix}`,
            rules: [
              { credentialId: oauthCred.id, methods: ["GET"], pathPatterns: ["/oauth-api/*"] }
            ]
          }
        }
      );
      expect(strictBundleRes.ok()).toBeTruthy();
      const { accessBundle: strictBundle } = (await strictBundleRes.json()) as {
        accessBundle: { id: string };
      };
      const patchBundleRes = await page.request.patch(
        `${BASE_URL}/api/v1/ce/agent-vault/projects/${projectId}/access-bundles/${strictBundle.id}`,
        {
          headers: authHeaders,
          data: { description: "Updated read-only bundle" }
        }
      );
      expect(patchBundleRes.ok()).toBeTruthy();

      const scopedSessRes = await page.request.post(
        `${BASE_URL}/api/v1/ce/agent-vault/projects/${projectId}/sessions`,
        {
          headers: authHeaders,
          data: { name: "Scoped Session", bundleIds: [strictBundle.id], ttlMinutes: 30 }
        }
      );
      expect(scopedSessRes.ok()).toBeTruthy();
      const { token: scopedToken } = (await scopedSessRes.json()) as { token: string };
      const bundleMethodBlocked = await page.request.post(
        `${BASE_URL}/api/v4/ce/agent-vault/proxy/execute`,
        {
          headers: { Authorization: `Bearer ${scopedToken}` },
          data: { credentialSlug: oauthCredSlug, method: "POST", path: "/oauth-api/me" }
        }
      );
      expect(bundleMethodBlocked.status()).toBe(403);

      // 6f. Test Delegation maxCalls=1 limit enforcement (429 on 2nd call)
      const delRes = await page.request.post(
        `${BASE_URL}/api/v1/ce/agent-vault/projects/${projectId}/delegations`,
        {
          headers: authHeaders,
          data: { delegateeName: "one-shot-agent", maxCalls: 1, ttlMinutes: 30 }
        }
      );
      expect(delRes.ok()).toBeTruthy();
      const { delegation } = (await delRes.json()) as { delegation: { id: string } };
      const delSessRes = await page.request.post(
        `${BASE_URL}/api/v1/ce/agent-vault/projects/${projectId}/sessions`,
        {
          headers: authHeaders,
          data: { name: "Delegated Session", delegationId: delegation.id, ttlMinutes: 30 }
        }
      );
      expect(delSessRes.ok()).toBeTruthy();
      const { token: delToken } = (await delSessRes.json()) as { token: string };
      const delCall1 = await page.request.post(`${BASE_URL}/api/v4/ce/agent-vault/proxy/execute`, {
        headers: { Authorization: `Bearer ${delToken}` },
        data: { credentialSlug: oauthCredSlug, method: "GET", path: "/oauth-api/del1" }
      });
      expect(delCall1.status()).toBe(200);
      const delCall2 = await page.request.post(`${BASE_URL}/api/v4/ce/agent-vault/proxy/execute`, {
        headers: { Authorization: `Bearer ${delToken}` },
        data: { credentialSlug: oauthCredSlug, method: "GET", path: "/oauth-api/del2" }
      });
      expect(delCall2.status()).toBe(429);

      // 7. Test CLI Local Broker Proxy Wrapper + list/skill commands
      const { startLocalBrokerProxy, executeSkillCall, listProjectResources } = (await import(
        "../../tools/agent-vault-ce-cli/agent-vault-ce-cli.mjs"
      )) as {
        startLocalBrokerProxy: (opts: {
          baseUrl: string;
          sessionToken: string;
          credentialSlug: string;
        }) => Promise<{ url: string; close: () => Promise<void> }>;
        executeSkillCall: (opts: {
          baseUrl: string;
          sessionToken: string;
          skillName: string;
          body?: string;
        }) => Promise<{ status: number; body: string }>;
        listProjectResources: (opts: {
          baseUrl: string;
          token: string;
          projectId: string;
        }) => Promise<{ credentials: unknown[]; accessBundles: unknown[]; skills: unknown[] }>;
      };
      const cliList = await listProjectResources({
        baseUrl: BASE_URL,
        token: userToken,
        projectId
      });
      expect(cliList.credentials.length).toBeGreaterThanOrEqual(3);
      expect(cliList.skills.length).toBeGreaterThanOrEqual(2);

      const cliSkillRes = await executeSkillCall({
        baseUrl: BASE_URL,
        sessionToken: sessionToken!,
        skillName: "db_password_login",
        body: JSON.stringify({ user: "{{credential.username}}", pass: "{{credential.password}}" })
      });
      expect(cliSkillRes.status).toBe(200);
      expect(cliSkillRes.body).not.toContain("SuperSecretDbPass!987");
      const localProxy = await startLocalBrokerProxy({
        baseUrl: BASE_URL,
        sessionToken: sessionToken!,
        credentialSlug: credSlug
      });
      try {
        const cliResp = await fetch(`${localProxy.url}/v1/chat/completions`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ prompt: "Hello via CLI local proxy" })
        });
        expect(cliResp.status).toBe(200);
        const cliText = await cliResp.text();
        expect(cliText).toContain("[REDACTED_BY_AGENT_VAULT]");
        expect(cliText).not.toContain("sk-live-super-secret-9999");
      } finally {
        await localProxy.close();
      }

      // 8. Phase 4: Audit Logs, LLM Usage Dashboard & Quota Enforcement (429)
      await page.goto(
        `${BASE_URL}/organizations/${orgId}/projects/agent-vault/${projectId}/audit-logs`,
        { waitUntil: "networkidle" }
      );
      const auditSec = page.getByTestId("ce-av-audit-usage-section");
      await expect(auditSec).toBeVisible({ timeout: 20_000 });
      await expect(auditSec.getByTestId("ce-av-usage-cards")).toContainText("3000", {
        timeout: 15_000
      });
      await expect(auditSec.getByTestId("ce-av-logs-list")).toContainText("redacted", {
        timeout: 15_000
      });
      await auditSec.scrollIntoViewIfNeeded();
      await page.screenshot({
        path: path.join(SCREENSHOT_DIR, "05-av-audit-logs-and-llm-usage.png"),
        fullPage: false
      });

      // Set monthlyTokenLimit to 1000 (already 3000 used) and confirm 429 enforcement
      const tokenQuotaRes = await page.request.put(
        `${BASE_URL}/api/v1/ce/agent-vault/projects/${projectId}/quotas`,
        {
          headers: authHeaders,
          data: { scopeType: "project", scopeId: projectId, monthlyTokenLimit: 1000 }
        }
      );
      expect(tokenQuotaRes.ok()).toBeTruthy();
      const tokenRateLimited = await page.request.post(
        `${BASE_URL}/api/v4/ce/agent-vault/proxy/execute`,
        {
          headers: { Authorization: `Bearer ${sessionToken}` },
          data: { credentialSlug: credSlug, method: "POST", path: "/v1/chat/completions" }
        }
      );
      expect(tokenRateLimited.status()).toBe(429);

      // Set RPM quota to 1 and confirm next brokered request returns 429
      const quotaRes = await page.request.put(
        `${BASE_URL}/api/v1/ce/agent-vault/projects/${projectId}/quotas`,
        {
          headers: authHeaders,
          data: { scopeType: "project", scopeId: projectId, rpmLimit: 1 }
        }
      );
      expect(quotaRes.ok()).toBeTruthy();

      const rateLimited = await page.request.post(
        `${BASE_URL}/api/v4/ce/agent-vault/proxy/execute`,
        {
          headers: { Authorization: `Bearer ${sessionToken}` },
          data: { credentialSlug: credSlug, method: "POST", path: "/v1/chat/completions" }
        }
      );
      expect(rateLimited.status()).toBe(429);

      // Settings page verification (Project Quotas & SSRF policy UI)
      await page.goto(
        `${BASE_URL}/organizations/${orgId}/projects/agent-vault/${projectId}/settings`,
        { waitUntil: "networkidle" }
      );
      const settingsSec = page.getByTestId("ce-av-settings-section");
      await expect(settingsSec).toBeVisible({ timeout: 20_000 });
      await settingsSec.scrollIntoViewIfNeeded();
      await page.screenshot({
        path: path.join(SCREENSHOT_DIR, "06-av-settings-policy.png"),
        fullPage: false
      });

      // CSV export verification
      const csvRes = await page.request.get(
        `${BASE_URL}/api/v1/ce/agent-vault/projects/${projectId}/session-logs?format=csv`,
        { headers: authHeaders }
      );
      expect(csvRes.ok()).toBeTruthy();
      expect(await csvRes.text()).toContain("id,sessionId,method,targetUrl");
    } finally {
      mockServer.close();
    }
  });
});
