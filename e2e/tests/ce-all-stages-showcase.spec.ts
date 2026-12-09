import fs from "node:fs";
import path from "node:path";
import { expect, test } from "@playwright/test";

const BASE_URL = process.env.CE_E2E_BASE_URL || "http://localhost:8088";
const SHOT_DIR = path.resolve(__dirname, "../screenshots/showcase");

const ADMIN_EMAIL = "ce-admin@infisical.local";
const ADMIN_PASSWORD = "CeStrongPassword123!";

test.use({ viewport: { width: 1600, height: 1080 } });

const loginAsAdmin = async (page: import("@playwright/test").Page) => {
  await page.goto(`${BASE_URL}/login`, { waitUntil: "domcontentloaded", timeout: 45_000 });
  const emailInput = page.locator('input[type="email"], input[name="email"]').first();
  await emailInput.waitFor({ state: "visible", timeout: 30_000 });
  await emailInput.fill(ADMIN_EMAIL);
  await page.locator('input[type="password"]').first().fill(ADMIN_PASSWORD);
  await page.locator('button[type="submit"]').first().click();

  await page.waitForURL(
    (url) => !url.pathname.startsWith("/login") || url.pathname.includes("select-organization"),
    { timeout: 25_000 }
  );
  if (page.url().includes("/login/select-organization")) {
    await page.getByText("CE Test Org").first().click();
    await page.waitForURL(/\/organizations\//, { timeout: 25_000 });
  }
  await expect(page.getByText("CE Test Org").first()).toBeVisible({ timeout: 25_000 });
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
  return { userToken, orgId: organizations[0].id, orgSlug: organizations[0].slug };
};

test.describe("CE Stages 1-8 Full-Screen Showcase & Verification (1600x1080)", () => {
  test("verifies new v2.1 APIs and captures full-page screenshots across all 1-8 stages", async ({
    page
  }) => {
    test.setTimeout(240_000);
    fs.mkdirSync(SHOT_DIR, { recursive: true });
    const suffix = Date.now().toString().slice(-6);

    await loginAsAdmin(page);
    const { userToken, orgId } = await getAuthContext(page);
    const authHeaders = { Authorization: `Bearer ${userToken}` };

    const dismissModal = async () => {
      const overlay = page.locator('[data-slot="dialog-overlay"]');
      if (await overlay.isVisible().catch(() => false)) {
        await page.keyboard.press("Escape");
        await overlay.waitFor({ state: "hidden", timeout: 4_000 }).catch(() => {});
      }
    };

    // Create a Secrets project for Stage 1 & Stage 2 verification
    const smProjRes = await page.request.post(`${BASE_URL}/api/v1/projects`, {
      headers: authHeaders,
      data: { projectName: `CE Showcase SM ${suffix}`, type: "secret-manager" }
    });
    expect(smProjRes.ok()).toBeTruthy();
    const { project: smProj } = (await smProjRes.json()) as { project: { id: string } };

    // Verify Stage 1 PITR commits & retention API (maxPitrCommits, pitrRetentionDays)
    const retRes = await page.request.put(
      `${BASE_URL}/api/v1/ce/projects/${smProj.id}/secret-version-retention`,
      {
        headers: authHeaders,
        data: { maxVersions: 10, retentionDays: 30, maxPitrCommits: 50, pitrRetentionDays: 30 }
      }
    );
    expect(retRes.ok()).toBeTruthy();
    const pitrListRes = await page.request.get(
      `${BASE_URL}/api/v1/ce/projects/${smProj.id}/pitr/commits?envSlug=dev&secretPath=/`,
      { headers: authHeaders }
    );
    expect(pitrListRes.ok()).toBeTruthy();

    // Verify Stage 2 Approval Policies, Requests, Grants & Org Additional Privileges API
    const userMeRes = await page.request.get(`${BASE_URL}/api/v1/user`, { headers: authHeaders });
    const meJson = (await userMeRes.json()) as { user?: { id?: string }; id?: string };
    const myUserId = meJson.user?.id ?? meJson.id;
    expect(myUserId).toBeTruthy();

    const polRes = await page.request.post(
      `${BASE_URL}/api/v1/ce/access-control/projects/${smProj.id}/approval-policies`,
      {
        headers: authHeaders,
        data: {
          name: `Prod Change Policy ${suffix}`,
          policyType: "secret_access",
          envSlug: "prod",
          secretPath: "/",
          approverUserIds: [myUserId!],
          approvalsRequired: 1,
          allowSelfApproval: true
        }
      }
    );
    expect(polRes.ok()).toBeTruthy();
    const { policy } = (await polRes.json()) as { policy: { id: string } };

    const reqRes = await page.request.post(
      `${BASE_URL}/api/v1/ce/access-control/projects/${smProj.id}/approval-requests`,
      {
        headers: authHeaders,
        data: { policyId: policy.id, justification: "E2E temp access check", ttlMinutes: 30 }
      }
    );
    expect(reqRes.ok()).toBeTruthy();
    const { request: apReq } = (await reqRes.json()) as {
      request: { id: string; requesterId: string };
    };
    // Ensure policy approver includes actual actor principal id
    await page.request.patch(
      `${BASE_URL}/api/v1/ce/access-control/projects/${smProj.id}/approval-policies/${policy.id}`,
      { headers: authHeaders, data: { approverUserIds: [apReq.requesterId] } }
    );

    const revRes = await page.request.post(
      `${BASE_URL}/api/v1/ce/access-control/projects/${smProj.id}/approval-requests/${apReq.id}/review`,
      { headers: authHeaders, data: { decision: "approved", comment: "LGTM" } }
    );
    expect(revRes.ok()).toBeTruthy();

    const grantsRes = await page.request.get(
      `${BASE_URL}/api/v1/ce/access-control/projects/${smProj.id}/access-grants`,
      { headers: authHeaders }
    );
    expect(grantsRes.ok()).toBeTruthy();
    const { grants } = (await grantsRes.json()) as { grants: unknown[] };
    expect(grants.length).toBeGreaterThanOrEqual(1);

    // Verify Stage 4 SAML IdP Metadata XML parse endpoint
    const parseMetaRes = await page.request.post(
      `${BASE_URL}/api/v1/ce/sso/saml/config/parse-idp-metadata`,
      {
        headers: authHeaders,
        data: {
          xml: '<EntityDescriptor entityID="https://idp.ce.local"><IDPSSODescriptor><KeyDescriptor><ds:X509Certificate>MIIBIjANBgkq</ds:X509Certificate></KeyDescriptor><SingleSignOnService Location="https://idp.ce.local/sso"/></IDPSSODescriptor></EntityDescriptor>'
        }
      }
    );
    expect(parseMetaRes.ok()).toBeTruthy();

    // Screenshot 1: Stage 1 Project Settings -> Policies (Secret Version & PITR Retention)
    await page.goto(
      `${BASE_URL}/organizations/${orgId}/projects/secret-management/${smProj.id}/settings`,
      { waitUntil: "domcontentloaded" }
    );
    await page.getByText("Policies", { exact: true }).first().click();
    await expect(page.getByTestId("secret-version-retention-section")).toBeVisible({ timeout: 25_000 });
    await expect(page.getByTestId("ce-pitr-timeline-section")).toBeVisible({ timeout: 25_000 });
    await dismissModal();
    await page.screenshot({
      path: path.join(SHOT_DIR, "01-stage1-secret-version-retention.png"),
      fullPage: true
    });

    // Screenshot 2: Stage 2 Project Approval Workflows (Policies, Requests, Grants)
    await page.goto(
      `${BASE_URL}/organizations/${orgId}/projects/secret-management/${smProj.id}/approval`,
      { waitUntil: "domcontentloaded" }
    );
    await expect(page.getByTestId("ce-approval-workflows-section")).toBeVisible({ timeout: 20_000 });
    await dismissModal();
    await page.screenshot({
      path: path.join(SHOT_DIR, "02-stage2-approval-workflows.png"),
      fullPage: true
    });

    // Screenshot 2b: Stage 2 Project Access Control (Custom Roles, Additional Privileges, Evaluator)
    await page.goto(
      `${BASE_URL}/organizations/${orgId}/projects/secret-management/${smProj.id}/access-management`,
      { waitUntil: "domcontentloaded" }
    );
    await page.getByText("Roles", { exact: true }).first().click();
    await expect(page.getByTestId("ce-access-controls-section")).toBeVisible({ timeout: 25_000 });
    await dismissModal();
    await page.screenshot({
      path: path.join(SHOT_DIR, "02b-stage2-project-access-controls.png"),
      fullPage: true
    });

    // Screenshot 3: Stage 3-5 Organization Settings -> SSO (OIDC, SAML + Download XML, LDAP)
    await page.goto(
      `${BASE_URL}/organizations/${orgId}/settings?selectedTab=sso-settings`,
      { waitUntil: "domcontentloaded" }
    );
    await page.waitForTimeout(2500);
    await dismissModal();
    await page.screenshot({
      path: path.join(SHOT_DIR, "03-stage3-4-5-org-sso-oidc-saml-ldap.png"),
      fullPage: true
    });

    // Screenshot 4: Stage 6 Organization Settings -> Provisioning (SCIM 2.0 Tokens & Events)
    await page.goto(
      `${BASE_URL}/organizations/${orgId}/settings?selectedTab=provisioning-settings`,
      { waitUntil: "domcontentloaded" }
    );
    await page.waitForTimeout(2000);
    await dismissModal();
    await page.screenshot({
      path: path.join(SHOT_DIR, "04-stage6-org-scim-provisioning.png"),
      fullPage: true
    });

    // Verify Stage 7 PAM S3 Recording Storage Settings API
    const pamRecGet = await page.request.get(`${BASE_URL}/api/v1/ce/pam/settings/recording-storage`, {
      headers: authHeaders
    });
    expect(pamRecGet.ok()).toBeTruthy();

    // Screenshot 5: Stage 7 PAM Accounts & Resources (12 resource types incl. Active Directory + S3/Policies)
    await page.goto(`${BASE_URL}/organizations/${orgId}/pam/accounts`, {
      waitUntil: "domcontentloaded"
    });
    await expect(page.getByTestId("ce-pam-settings-and-policies")).toBeVisible({ timeout: 25_000 });
    await dismissModal();
    await page.screenshot({
      path: path.join(SHOT_DIR, "05-stage7-pam-accounts-workspace.png"),
      fullPage: true
    });

    // Screenshot 6: Stage 7 PAM Discovery
    await page.goto(`${BASE_URL}/organizations/${orgId}/pam/discovery`, {
      waitUntil: "domcontentloaded"
    });
    await expect(page.getByTestId("ce-pam-settings-and-policies")).toBeVisible({ timeout: 25_000 });
    await dismissModal();
    await page.screenshot({
      path: path.join(SHOT_DIR, "06-stage7-pam-discovery.png"),
      fullPage: true
    });

    // Create Agent Vault project for Stage 8 full-screen captures + MCP server verification
    const avProjRes = await page.request.post(`${BASE_URL}/api/v1/projects`, {
      headers: authHeaders,
      data: { projectName: `CE Showcase AV ${suffix}`, type: "agent-vault" }
    });
    expect(avProjRes.ok()).toBeTruthy();
    const { project: avProj } = (await avProjRes.json()) as { project: { id: string } };

    // Verify Stage 8 Agent Vault S3 Session Log Storage & Usage Summary (byDay/byCredential) API
    const avLogStorageRes = await page.request.get(
      `${BASE_URL}/api/v1/ce/agent-vault/projects/${avProj.id}/session-log-storage`,
      { headers: authHeaders }
    );
    expect(avLogStorageRes.ok()).toBeTruthy();

    // Verify Stage 8 MCP JSON-RPC 2.0 Server (initialize + tools/list)
    const mcpSkillRes = await page.request.post(
      `${BASE_URL}/api/v1/ce/agent-vault/projects/${avProj.id}/skills`,
      {
        headers: authHeaders,
        data: {
          name: "mcp_demo_tool",
          method: "POST",
          pathTemplate: "/v1/demo",
          riskLevel: "low"
        }
      }
    );
    expect(mcpSkillRes.ok()).toBeTruthy();
    const mcpSessRes = await page.request.post(
      `${BASE_URL}/api/v1/ce/agent-vault/projects/${avProj.id}/sessions`,
      { headers: authHeaders, data: { name: "MCP Client Session", ttlMinutes: 30 } }
    );
    expect(mcpSessRes.ok()).toBeTruthy();
    const { token: mcpToken } = (await mcpSessRes.json()) as { token: string };

    const mcpInit = await page.request.post(`${BASE_URL}/api/v4/ce/agent-vault/proxy/mcp`, {
      headers: { Authorization: `Bearer ${mcpToken}` },
      data: { jsonrpc: "2.0", id: 1, method: "initialize" }
    });
    expect(mcpInit.ok()).toBeTruthy();
    const mcpInitBody = (await mcpInit.json()) as {
      result: { serverInfo: { name: string } };
    };
    expect(mcpInitBody.result.serverInfo.name).toBe("infisical-ce-agent-vault-mcp");

    const mcpTools = await page.request.post(`${BASE_URL}/api/v4/ce/agent-vault/proxy/mcp`, {
      headers: { Authorization: `Bearer ${mcpToken}` },
      data: { jsonrpc: "2.0", id: 2, method: "tools/list" }
    });
    expect(mcpTools.ok()).toBeTruthy();
    const mcpToolsBody = (await mcpTools.json()) as {
      result: { tools: Array<{ name: string }> };
    };
    expect(mcpToolsBody.result.tools.some((t) => t.name === "mcp_demo_tool")).toBe(true);

    // Screenshot 7: Stage 8 Agent Vault Services (Credentials, Personal Override, 3-Legged OAuth)
    await page.goto(
      `${BASE_URL}/organizations/${orgId}/projects/agent-vault/${avProj.id}/services`,
      { waitUntil: "domcontentloaded" }
    );
    await expect(page.getByTestId("ce-av-services-section")).toBeVisible({ timeout: 20_000 });
    await dismissModal();
    await page.screenshot({
      path: path.join(SHOT_DIR, "07-stage8-av-services-oauth.png"),
      fullPage: true
    });

    // Screenshot 8: Stage 8 Agent Vault Sessions & Live Broker Test Console
    await page.goto(
      `${BASE_URL}/organizations/${orgId}/projects/agent-vault/${avProj.id}/sessions`,
      { waitUntil: "domcontentloaded" }
    );
    await expect(page.getByTestId("ce-av-sessions-section")).toBeVisible({ timeout: 20_000 });
    await page.screenshot({
      path: path.join(SHOT_DIR, "08-stage8-av-sessions-console.png"),
      fullPage: true
    });

    // Screenshot 9: Stage 8 Agent Vault Skills & Hooks
    await page.goto(
      `${BASE_URL}/organizations/${orgId}/projects/agent-vault/${avProj.id}/hooks`,
      { waitUntil: "domcontentloaded" }
    );
    await expect(page.getByTestId("ce-av-hooks-section")).toBeVisible({ timeout: 20_000 });
    await page.screenshot({
      path: path.join(SHOT_DIR, "09-stage8-av-guardrail-hooks.png"),
      fullPage: true
    });

    // Screenshot 10: Stage 8 Agent Vault Audit Logs, LLM Usage & Quotas
    await page.goto(
      `${BASE_URL}/organizations/${orgId}/projects/agent-vault/${avProj.id}/audit-logs`,
      { waitUntil: "domcontentloaded" }
    );
    await expect(page.getByTestId("ce-av-audit-usage-section")).toBeVisible({ timeout: 20_000 });
    await page.screenshot({
      path: path.join(SHOT_DIR, "10-stage8-av-audit-usage-quotas.png"),
      fullPage: true
    });

    // Screenshot 11: Stage 8 Agent Vault Settings (Quotas & SSRF Policy)
    await page.goto(
      `${BASE_URL}/organizations/${orgId}/projects/agent-vault/${avProj.id}/settings`,
      { waitUntil: "domcontentloaded" }
    );
    await expect(page.getByTestId("ce-av-settings-section")).toBeVisible({ timeout: 20_000 });
    await page.screenshot({
      path: path.join(SHOT_DIR, "11-stage8-av-settings-ssrf.png"),
      fullPage: true
    });

    // Screenshot 12: v4 SCIM Provisioning (with Refresh button parity)
    await page.goto(
      `${BASE_URL}/v4/organizations/${orgId}/sso?selectedTab=provisioning`,
      { waitUntil: "domcontentloaded" }
    );
    await page.waitForTimeout(2500);
    await page.screenshot({
      path: path.join(SHOT_DIR, "12-v4-scim-provisioning-parity.png"),
      fullPage: true
    });
  });
});
