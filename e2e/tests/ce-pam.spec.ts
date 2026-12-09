import { execFileSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { expect, test } from "@playwright/test";

const BASE_URL = process.env.CE_E2E_BASE_URL || "http://localhost:8088";
const SCREENSHOT_DIR = path.resolve(__dirname, "../screenshots/pam");

const ADMIN_EMAIL = "ce-admin@infisical.local";
const ADMIN_PASSWORD = "CeStrongPassword123!";

const loginAsAdmin = async (page: import("@playwright/test").Page) => {
  await page.goto(`${BASE_URL}/login`, { waitUntil: "networkidle" });
  const emailInput = page.locator('input[type="email"], input[name="email"]').first();
  await emailInput.waitFor({ state: "visible", timeout: 15_000 });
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

test.describe("CE PAM (Privileged Access Management) Full-Feature E2E", () => {
  test("verifies Phase 1-4: Vault, Heartbeat, JIT Approval, Web SQL + Native TCP Broker, Encrypted Recording, Discovery, Device Posture, and Reports", async ({
    page
  }) => {
    fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
    const suffix = Date.now().toString().slice(-6);
    const resourceName = `prod-postgres-${suffix}`;
    const accountName = `pg-admin-${suffix}`;
    const discoveryName = `db-discovery-${suffix}`;
    const postureName = `disk-enc-policy-${suffix}`;

    await loginAsAdmin(page);
    const { userToken, orgId } = await getAuthContext(page);
    const authHeaders = { Authorization: `Bearer ${userToken}` };

    await page.goto(`${BASE_URL}/organizations/${orgId}/pam/accounts`, {
      waitUntil: "networkidle"
    });
    const workspace = page.getByTestId("ce-pam-workspace");
    await workspace.waitFor({ state: "visible", timeout: 20_000 });
    await expect(workspace.getByTestId("ce-pam-storage-badge")).toContainText("DB");

    // Phase 1: Create PostgreSQL resource pointing to live Podman Postgres (ce-db:5432)
    await workspace.getByTestId("ce-pam-res-name").fill(resourceName);
    await workspace.getByTestId("ce-pam-res-type").selectOption("postgres");
    await workspace.getByTestId("ce-pam-res-host").fill("ce-db");
    await workspace.getByTestId("ce-pam-res-port").fill("5432");
    await workspace.getByTestId("ce-pam-res-db").fill("infisical");
    await workspace.getByTestId("ce-pam-create-res-btn").click();

    const resourcesList = workspace.getByTestId("ce-pam-resources-list");
    await expect(resourcesList).toContainText(resourceName, { timeout: 15_000 });

    const listRes = await page.request.get(`${BASE_URL}/api/v1/ce/pam/resources`, {
      headers: authHeaders
    });
    expect(listRes.ok()).toBeTruthy();
    const listBody = (await listRes.json()) as {
      resources: Array<{ id: string; name: string }>;
    };
    const createdResource = listBody.resources.find((r) => r.name === resourceName);
    expect(createdResource).toBeTruthy();

    // Run live TCP/Postgres heartbeat
    await workspace.getByTestId(`ce-pam-heartbeat-${createdResource!.id}`).click();
    await expect(workspace.getByTestId(`ce-pam-health-${createdResource!.id}`)).toHaveText(
      "healthy",
      { timeout: 15_000 }
    );

    // Vault privileged account with KMS encryption
    await workspace.getByTestId("ce-pam-acc-resource").selectOption(createdResource!.id);
    await workspace.getByTestId("ce-pam-acc-name").fill(accountName);
    await workspace.getByTestId("ce-pam-acc-username").fill("infisical");
    await workspace.getByTestId("ce-pam-acc-password").fill("infisical");
    await workspace.getByTestId("ce-pam-create-acc-btn").click();

    const accountsList = workspace.getByTestId("ce-pam-accounts-list");
    await expect(accountsList).toContainText(accountName, { timeout: 15_000 });

    await workspace.scrollIntoViewIfNeeded();
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "01-pam-vault-resource-heartbeat.png"),
      fullPage: false
    });

    const accountsRes = await page.request.get(`${BASE_URL}/api/v1/ce/pam/accounts`, {
      headers: authHeaders
    });
    expect(accountsRes.ok()).toBeTruthy();
    const accountsBody = (await accountsRes.json()) as {
      accounts: Array<{ id: string; name: string }>;
    };
    const createdAccount = accountsBody.accounts.find((a) => a.name === accountName);
    expect(createdAccount).toBeTruthy();

    // Phase 1 API verification: folder, template, and credential rotation
    const folderRes = await page.request.post(`${BASE_URL}/api/v1/ce/pam/folders`, {
      headers: authHeaders,
      data: { name: `prod-folder-${suffix}`, description: "Production DBs" }
    });
    expect(folderRes.ok()).toBeTruthy();

    const templateRes = await page.request.post(`${BASE_URL}/api/v1/ce/pam/templates`, {
      headers: authHeaders,
      data: {
        name: `pg-template-${suffix}`,
        resourceType: "postgres",
        authType: "password",
        defaultRotationIntervalDays: 30
      }
    });
    expect(templateRes.ok()).toBeTruthy();

    const rotateTargetRes = await page.request.post(`${BASE_URL}/api/v1/ce/pam/accounts`, {
      headers: authHeaders,
      data: {
        resourceId: createdResource!.id,
        name: `pg-rotate-${suffix}`,
        username: "infisical",
        authType: "password",
        credentials: { password: "InitialStrongPassword!123" },
        requireApproval: false
      }
    });
    expect(rotateTargetRes.ok()).toBeTruthy();
    const rotateTargetBody = (await rotateTargetRes.json()) as { account: { id: string } };

    const rotateRes = await page.request.post(
      `${BASE_URL}/api/v1/ce/pam/accounts/${rotateTargetBody.account.id}/rotate`,
      {
        headers: authHeaders,
        data: { newPassword: "RotatedStrongPassword!456", skipRemoteUpdate: true }
      }
    );
    expect(rotateRes.ok()).toBeTruthy();

    // Phase 2: JIT Access Request -> Approve
    await workspace.getByTestId("ce-pam-tab-requests").click();
    await workspace.getByTestId("ce-pam-req-account").selectOption(createdAccount!.id);
    await workspace
      .getByTestId("ce-pam-req-justification")
      .fill("Investigate production query latency");
    await workspace.getByTestId("ce-pam-req-ttl").fill("30");
    await workspace.getByTestId("ce-pam-submit-req-btn").click();

    const requestsList = workspace.getByTestId("ce-pam-requests-list");
    await expect(requestsList).toContainText("Investigate production query latency", {
      timeout: 15_000
    });

    const reqsRes = await page.request.get(`${BASE_URL}/api/v1/ce/pam/access-requests`, {
      headers: authHeaders
    });
    expect(reqsRes.ok()).toBeTruthy();
    const reqsBody = (await reqsRes.json()) as {
      accessRequests: Array<{ id: string; accountId: string; status: string }>;
    };
    const pendingReq = reqsBody.accessRequests.find(
      (r) => r.accountId === createdAccount!.id && r.status === "pending"
    );
    expect(pendingReq).toBeTruthy();

    await workspace.getByTestId(`ce-pam-approve-${pendingReq!.id}`).click();
    await expect(requestsList).toContainText("approved", { timeout: 15_000 });

    await workspace.scrollIntoViewIfNeeded();
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "02-pam-jit-request-approved.png"),
      fullPage: false
    });

    // Phase 2A + 2B: Start Native TCP + Web SQL session
    await workspace.getByTestId("ce-pam-tab-vault").click();
    await workspace.getByTestId(`ce-pam-connect-tcp-${createdAccount!.id}`).click();

    await expect(workspace.getByTestId("ce-pam-sessions-tab")).toBeVisible({ timeout: 15_000 });
    await expect(workspace.getByTestId("ce-pam-native-tcp-banner")).toBeVisible({
      timeout: 15_000
    });

    // Execute live SELECT query against ce-db
    await workspace.getByTestId("ce-pam-sql-input").fill("SELECT current_user, current_database();");
    await workspace.getByTestId("ce-pam-run-sql-btn").click();
    await expect(workspace.getByTestId("ce-pam-sql-result")).toContainText("infisical", {
      timeout: 15_000
    });

    // Execute blocked DDL query and verify command policy rejection
    await workspace.getByTestId("ce-pam-sql-input").fill("DROP DATABASE prod;");
    await workspace.getByTestId("ce-pam-run-sql-btn").click();
    await expect(workspace.getByTestId("ce-pam-sql-error")).toContainText("blocked", {
      timeout: 15_000
    });

    // Phase 3: Save encrypted Asciicast v2 recording and decrypt for playback
    await workspace.getByTestId("ce-pam-save-recording-btn").click();
    await expect(workspace.getByTestId("ce-pam-recording-viewer")).toContainText("current_user", {
      timeout: 15_000
    });
    await expect(workspace.getByTestId("ce-pam-activities-list")).toContainText("DROP DATABASE", {
      timeout: 15_000
    });

    await workspace.scrollIntoViewIfNeeded();
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "03-pam-sql-console-and-recording.png"),
      fullPage: false
    });

    // Terminate active session via Kill-Switch
    const sessionsRes = await page.request.get(`${BASE_URL}/api/v1/ce/pam/sessions`, {
      headers: authHeaders
    });
    expect(sessionsRes.ok()).toBeTruthy();
    const sessionsBody = (await sessionsRes.json()) as {
      sessions: Array<{ id: string; status: string }>;
    };
    const activeSession = sessionsBody.sessions.find((s) => s.status === "active");
    expect(activeSession).toBeTruthy();

    await workspace.getByTestId(`ce-pam-terminate-${activeSession!.id}`).click();
    await expect(workspace.getByTestId("ce-pam-sessions-list")).toContainText("terminated", {
      timeout: 15_000
    });

    // Phase 4: Discovery scan & import + Device Posture policy
    await workspace.getByTestId("ce-pam-tab-governance").click();
    await workspace.getByTestId("ce-pam-disc-name").fill(discoveryName);
    await workspace.getByTestId("ce-pam-disc-host").fill("ce-db");
    await workspace.getByTestId("ce-pam-disc-port").fill("5432");
    await workspace.getByTestId("ce-pam-create-disc-btn").click();

    await expect(workspace.getByTestId("ce-pam-discovered-assets")).toContainText("ce-db:5432", {
      timeout: 15_000
    });

    const discAfterScan = await page.request.get(`${BASE_URL}/api/v1/ce/pam/discovery/sources`, {
      headers: authHeaders
    });
    expect(discAfterScan.ok()).toBeTruthy();
    const discAfterBody = (await discAfterScan.json()) as {
      assets: Array<{ id: string; host: string; status: string }>;
    };
    const discoveredAsset = discAfterBody.assets.find(
      (a) => a.host === "ce-db" && a.status === "discovered"
    );
    expect(discoveredAsset).toBeTruthy();
    await workspace.getByTestId(`ce-pam-import-${discoveredAsset!.id}`).click();
    await expect(workspace.getByTestId("ce-pam-discovered-assets")).toContainText("imported", {
      timeout: 15_000
    });

    // Create Device Posture policy requiring disk encryption
    await workspace.getByTestId("ce-pam-posture-name").fill(postureName);
    await workspace.getByTestId("ce-pam-create-posture-btn").click();
    await expect(workspace.getByTestId("ce-pam-posture-list")).toContainText(postureName, {
      timeout: 15_000
    });

    await workspace.scrollIntoViewIfNeeded();
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "04-pam-governance-discovery-posture.png"),
      fullPage: false
    });

    // Verify Device Posture enforcement blocks non-compliant device with 403
    const blockedTicketRes = await page.request.post(
      `${BASE_URL}/api/v1/ce/pam/accounts/${createdAccount!.id}/session-ticket`,
      {
        headers: authHeaders,
        data: {
          devicePosture: {
            os: "macOS",
            diskEncrypted: false,
            firewallEnabled: true
          }
        }
      }
    );
    expect(blockedTicketRes.status()).toBe(403);

    // Verify CSV & JSON compliance reports + v4 API parity
    const csvRes = await page.request.get(
      `${BASE_URL}/api/v1/ce/pam/reports/sessions?format=csv`,
      { headers: authHeaders }
    );
    expect(csvRes.ok()).toBeTruthy();
    expect(await csvRes.text()).toContain("id,orgId,accountId,userId,protocol,status");

    const jsonReportRes = await page.request.get(
      `${BASE_URL}/api/v1/ce/pam/reports/sessions?format=json`,
      { headers: authHeaders }
    );
    expect(jsonReportRes.ok()).toBeTruthy();

    const v4Res = await page.request.get(`${BASE_URL}/api/v4/ce/pam/resources`, {
      headers: authHeaders
    });
    expect(v4Res.ok()).toBeTruthy();
    const v4Body = (await v4Res.json()) as { resources: Array<{ name: string }> };
    expect(v4Body.resources.some((r) => r.name === resourceName)).toBe(true);
  });

  test("verifies live Web SSH Terminal (xterm.js + ssh2 + asciicast) and PAM CLI wrapper against real OpenSSH and Postgres containers", async ({
    page
  }) => {
    fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
    const suffix = Date.now().toString().slice(-6);
    const sshResName = `live-openssh-${suffix}`;
    const sshAccName = `ssh-pamuser-${suffix}`;
    const pgResName = `cli-postgres-${suffix}`;
    const pgAccName = `cli-pg-admin-${suffix}`;

    await loginAsAdmin(page);
    const { userToken, orgId } = await getAuthContext(page);
    const authHeaders = { Authorization: `Bearer ${userToken}` };

    // 1. Create live OpenSSH resource & account
    const sshResCreate = await page.request.post(`${BASE_URL}/api/v1/ce/pam/resources`, {
      headers: authHeaders,
      data: {
        name: sshResName,
        resourceType: "ssh",
        host: "ce-openssh",
        port: 2222,
        connectionConfig: {}
      }
    });
    expect(sshResCreate.ok()).toBeTruthy();
    const { resource: sshResource } = (await sshResCreate.json()) as {
      resource: { id: string };
    };

    const sshHb = await page.request.post(
      `${BASE_URL}/api/v1/ce/pam/resources/${sshResource.id}/heartbeat`,
      { headers: authHeaders, data: {} }
    );
    expect(sshHb.ok()).toBeTruthy();
    const hbBody = (await sshHb.json()) as { healthy: boolean };
    expect(hbBody.healthy).toBe(true);

    const sshAccCreate = await page.request.post(`${BASE_URL}/api/v1/ce/pam/accounts`, {
      headers: authHeaders,
      data: {
        resourceId: sshResource.id,
        name: sshAccName,
        username: "pamuser",
        authType: "password",
        credentials: { password: "PamSshPassword123!" },
        requireApproval: false
      }
    });
    expect(sshAccCreate.ok()).toBeTruthy();
    const { account: sshAccount } = (await sshAccCreate.json()) as {
      account: { id: string };
    };

    // 2. Open browser PAM page and launch interactive xterm.js Web SSH Terminal
    await page.goto(`${BASE_URL}/organizations/${orgId}/pam/accounts`, {
      waitUntil: "networkidle"
    });
    const workspace = page.getByTestId("ce-pam-workspace");
    await workspace.waitFor({ state: "visible", timeout: 20_000 });

    const webConnectBtn = workspace.getByTestId(`ce-pam-connect-web-${sshAccount.id}`);
    await webConnectBtn.waitFor({ state: "visible", timeout: 15_000 });
    await webConnectBtn.click();

    const webTerm = workspace.getByTestId("ce-pam-web-terminal");
    await expect(webTerm).toBeVisible({ timeout: 15_000 });
    await expect(webTerm.getByTestId("ce-pam-terminal-status")).toHaveText("connected", {
      timeout: 15_000
    });

    // Send live shell commands over WebSocket -> ssh2 -> OpenSSH container
    await webTerm
      .getByTestId("ce-pam-terminal-cmd-input")
      .fill('echo "CE_PAM_WEB_SSH_OK" && whoami && uname -s');
    await webTerm.getByTestId("ce-pam-terminal-send-btn").click();

    await expect(webTerm.getByTestId("ce-pam-terminal-transcript")).toContainText(
      "CE_PAM_WEB_SSH_OK",
      { timeout: 15_000 }
    );
    await expect(webTerm.getByTestId("ce-pam-terminal-transcript")).toContainText("pamuser", {
      timeout: 15_000
    });

    await webTerm.scrollIntoViewIfNeeded();
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "05-pam-web-ssh-terminal.png"),
      fullPage: false
    });

    // Disconnect and confirm automatic encrypted Asciicast v2 recording persistence
    await webTerm.getByTestId("ce-pam-terminal-disconnect-btn").click();
    await page.waitForTimeout(1000);

    const sessionsRes = await page.request.get(`${BASE_URL}/api/v1/ce/pam/sessions`, {
      headers: authHeaders
    });
    const { sessions } = (await sessionsRes.json()) as {
      sessions: Array<{ id: string; accountId: string; protocol: string }>;
    };
    const sshSession = sessions.find((s) => s.accountId === sshAccount.id && s.protocol === "ssh");
    expect(sshSession).toBeTruthy();

    const recRes = await page.request.get(
      `${BASE_URL}/api/v1/ce/pam/sessions/${sshSession!.id}/recording`,
      { headers: authHeaders }
    );
    expect(recRes.ok()).toBeTruthy();
    const recBody = (await recRes.json()) as {
      recording: { format: string; content: string };
    };
    expect(recBody.recording.format).toBe("asciicast-v2");
    expect(recBody.recording.content).toContain("CE_PAM_WEB_SSH_OK");

    // 3. Create live Postgres account for CLI sql verification
    const pgResCreate = await page.request.post(`${BASE_URL}/api/v1/ce/pam/resources`, {
      headers: authHeaders,
      data: {
        name: pgResName,
        resourceType: "postgres",
        host: "ce-db",
        port: 5432,
        connectionConfig: { database: "infisical" }
      }
    });
    expect(pgResCreate.ok()).toBeTruthy();
    const { resource: pgResource } = (await pgResCreate.json()) as { resource: { id: string } };

    const pgAccCreate = await page.request.post(`${BASE_URL}/api/v1/ce/pam/accounts`, {
      headers: authHeaders,
      data: {
        resourceId: pgResource.id,
        name: pgAccName,
        username: "infisical",
        authType: "password",
        credentials: { password: "infisical" },
        requireApproval: false
      }
    });
    expect(pgAccCreate.ok()).toBeTruthy();
    const { account: pgAccount } = (await pgAccCreate.json()) as { account: { id: string } };

    // 4. Execute PAM CLI wrapper (list, connect SSH, sql Postgres)
    const cliPath = path.resolve(__dirname, "../../tools/pam-ce-cli/pam-ce-cli.mjs");
    const cliEnv = {
      ...process.env,
      INFISICAL_API_URL: BASE_URL,
      INFISICAL_TOKEN: userToken
    };

    const listOut = execFileSync("node", [cliPath, "list"], { env: cliEnv, encoding: "utf8" });
    expect(listOut).toContain(sshResName);

    const cliSshOut = execFileSync(
      "node",
      [cliPath, "connect", "--account-id", sshAccount.id, "--command", "echo CE_PAM_CLI_SSH_OK && whoami"],
      { env: cliEnv, encoding: "utf8" }
    );
    expect(cliSshOut).toContain("CE_PAM_CLI_SSH_OK");
    expect(cliSshOut).toContain("pamuser");

    const cliSqlOut = execFileSync(
      "node",
      [cliPath, "sql", "--account-id", pgAccount.id, "--query", "SELECT current_user AS u;"],
      { env: cliEnv, encoding: "utf8" }
    );
    expect(cliSqlOut).toContain('"u": "infisical"');

    // 5. Verify PostgreSQL & RDP Local TCP-over-WebSocket Tunnels via CLI wrapper module
    const { buildWsUrl, startLocalTcpTunnel } = (await import(
      "../../tools/pam-ce-cli/pam-ce-cli.mjs"
    )) as {
      buildWsUrl: (baseUrl: string, sessionId: string, protocol: string, ticket: string) => string;
      startLocalTcpTunnel: (opts: {
        wsUrl: string;
        localPort?: number;
      }) => Promise<{ host: string; port: number; close: () => Promise<void> }>;
    };

    // 5a. PostgreSQL binary TCP tunnel -> live ce-db:5432 SSLRequest ('N' response)
    const pgTicketRes = await page.request.post(
      `${BASE_URL}/api/v4/ce/pam/accounts/${pgAccount.id}/session-ticket`,
      {
        headers: authHeaders,
        data: {
          enableNativeTcp: false,
          devicePosture: { os: "macOS", diskEncrypted: true, firewallEnabled: true }
        }
      }
    );
    expect(pgTicketRes.ok()).toBeTruthy();
    const pgTicketBody = (await pgTicketRes.json()) as {
      session: { id: string };
      ticket: string;
    };
    const pgTunnel = await startLocalTcpTunnel({
      wsUrl: buildWsUrl(BASE_URL, pgTicketBody.session.id, "tcp", pgTicketBody.ticket)
    });
    try {
      const pgWireReply = await new Promise<string>((resolve, reject) => {
        const sock = net.createConnection({ host: pgTunnel.host, port: pgTunnel.port }, () => {
          // PostgreSQL Wire Protocol v3 SSLRequest: length=8, code=80877103
          const sslReq = Buffer.from([0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f]);
          sock.write(sslReq);
        });
        sock.once("data", (chunk) => {
          sock.destroy();
          resolve(chunk.toString("ascii"));
        });
        sock.once("error", reject);
        setTimeout(() => {
          sock.destroy();
          reject(new Error("PostgreSQL TCP tunnel timed out"));
        }, 10_000);
      });
      expect(["N", "S"]).toContain(pgWireReply);
    } finally {
      await pgTunnel.close();
    }

    // 5b. Live XRDP Server (ce-xrdp:3389) — Browser Web RDP Viewer + CLI Local TCP Tunnel X.224 Handshake
    const rdpResCreate = await page.request.post(`${BASE_URL}/api/v1/ce/pam/resources`, {
      headers: authHeaders,
      data: {
        name: `live-xrdp-${suffix}`,
        resourceType: "rdp",
        host: "ce-xrdp",
        port: 3389,
        connectionConfig: {}
      }
    });
    expect(rdpResCreate.ok()).toBeTruthy();
    const { resource: rdpResource } = (await rdpResCreate.json()) as { resource: { id: string } };

    const rdpAccCreate = await page.request.post(`${BASE_URL}/api/v1/ce/pam/accounts`, {
      headers: authHeaders,
      data: {
        resourceId: rdpResource.id,
        name: `xrdp-user-${suffix}`,
        username: "rdpuser",
        authType: "password",
        credentials: { password: "RdpStrongPassword!123" },
        requireApproval: false
      }
    });
    expect(rdpAccCreate.ok()).toBeTruthy();
    const { account: rdpAccount } = (await rdpAccCreate.json()) as { account: { id: string } };

    // Browser Web RDP Viewer -> live ce-xrdp:3389 X.224 Connection Confirm + screenshot
    await page.reload({ waitUntil: "networkidle" });
    await workspace.waitFor({ state: "visible", timeout: 20_000 });
    await workspace.getByTestId(`ce-pam-connect-web-${rdpAccount.id}`).click();
    const rdpViewer = workspace.getByTestId("ce-pam-rdp-viewer");
    await expect(rdpViewer).toBeVisible({ timeout: 15_000 });
    await expect(rdpViewer.getByTestId("ce-pam-rdp-status")).toHaveText("handshake_ok", {
      timeout: 15_000
    });
    await rdpViewer.scrollIntoViewIfNeeded();
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "06-pam-web-rdp-viewer.png"),
      fullPage: false
    });
    await rdpViewer.getByTestId("ce-pam-rdp-disconnect-btn").click();

    // CLI Local TCP Tunnel (/ws/rdp/:sessionId) -> live ce-xrdp:3389 X.224 Connection Confirm
    const rdpTicketRes = await page.request.post(
      `${BASE_URL}/api/v4/ce/pam/accounts/${rdpAccount.id}/session-ticket`,
      {
        headers: authHeaders,
        data: {
          enableNativeTcp: false,
          devicePosture: { os: "macOS", diskEncrypted: true, firewallEnabled: true }
        }
      }
    );
    expect(rdpTicketRes.ok()).toBeTruthy();
    const rdpTicketBody = (await rdpTicketRes.json()) as {
      session: { id: string };
      ticket: string;
    };
    const rdpTunnel = await startLocalTcpTunnel({
      wsUrl: buildWsUrl(BASE_URL, rdpTicketBody.session.id, "rdp", rdpTicketBody.ticket)
    });
    try {
      const rdpReply = await new Promise<Buffer>((resolve, reject) => {
        const sock = net.createConnection({ host: rdpTunnel.host, port: rdpTunnel.port }, () => {
          const x224Cr = Buffer.from([
            0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08,
            0x00, 0x00, 0x00, 0x00, 0x00
          ]);
          sock.write(x224Cr);
        });
        sock.once("data", (chunk) => {
          sock.destroy();
          resolve(chunk);
        });
        sock.once("error", reject);
        setTimeout(() => {
          sock.destroy();
          reject(new Error("RDP TCP tunnel timed out"));
        }, 10_000);
      });
      expect(rdpReply[0]).toBe(0x03);
      expect(rdpReply[5]).toBe(0xd0);
    } finally {
      await rdpTunnel.close();
    }
  });

  test("verifies multi-DB & infra engines (MariaDB/MySQL, Redis, MongoDB, ClickHouse, Web Proxy, Kubernetes, CUBRID, MSSQL) against live containers", async ({
    page
  }) => {
    fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
    const suffix = Date.now().toString().slice(-6);

    await loginAsAdmin(page);
    const { userToken, orgId } = await getAuthContext(page);
    const authHeaders = { Authorization: `Bearer ${userToken}` };

    const createAndStart = async (opts: {
      name: string;
      resourceType: string;
      host: string;
      port: number;
      connectionConfig?: Record<string, unknown>;
      tlsRejectUnauthorized?: boolean;
      username: string;
      password?: string;
      token?: string;
    }) => {
      const rRes = await page.request.post(`${BASE_URL}/api/v1/ce/pam/resources`, {
        headers: authHeaders,
        data: {
          name: opts.name,
          resourceType: opts.resourceType,
          host: opts.host,
          port: opts.port,
          connectionConfig: opts.connectionConfig ?? {},
          tlsRejectUnauthorized: opts.tlsRejectUnauthorized ?? true
        }
      });
      expect(rRes.ok()).toBeTruthy();
      const { resource } = (await rRes.json()) as { resource: { id: string } };

      const aRes = await page.request.post(`${BASE_URL}/api/v1/ce/pam/accounts`, {
        headers: authHeaders,
        data: {
          resourceId: resource.id,
          name: `${opts.name}-acc`,
          username: opts.username,
          authType: opts.token ? "token" : "password",
          credentials: opts.token ? { token: opts.token } : { password: opts.password ?? "" },
          requireApproval: false
        }
      });
      expect(aRes.ok()).toBeTruthy();
      const { account } = (await aRes.json()) as { account: { id: string } };

      const hbRes = await page.request.post(
        `${BASE_URL}/api/v1/ce/pam/resources/${resource.id}/heartbeat`,
        { headers: authHeaders, data: {} }
      );
      expect(hbRes.ok()).toBeTruthy();
      const hb = (await hbRes.json()) as { healthy: boolean; message: string };

      const tRes = await page.request.post(
        `${BASE_URL}/api/v4/ce/pam/accounts/${account.id}/session-ticket`,
        {
          headers: authHeaders,
          data: {
            enableNativeTcp: false,
            devicePosture: { os: "macOS", diskEncrypted: true, firewallEnabled: true }
          }
        }
      );
      expect(tRes.ok()).toBeTruthy();
      const ticketData = (await tRes.json()) as {
        session: { id: string };
        ticket: string;
        webProxyPath: string | null;
      };
      return { resource, account, hb, ...ticketData };
    };

    // 1. Live MariaDB / MySQL (ce-mariadb:3306)
    const mariadb = await createAndStart({
      name: `live-mariadb-${suffix}`,
      resourceType: "mysql",
      host: "ce-mariadb",
      port: 3306,
      connectionConfig: { database: "pamdb" },
      username: "root",
      password: "PamMysqlPassword123!"
    });
    expect(mariadb.hb.healthy).toBe(true);
    const mariaSql = await page.request.post(
      `${BASE_URL}/api/v1/ce/pam/sessions/${mariadb.session.id}/sql`,
      { headers: authHeaders, data: { sql: "SELECT DATABASE() AS db, 1+1 AS sum_val;" } }
    );
    expect(mariaSql.ok()).toBeTruthy();
    const mariaBody = (await mariaSql.json()) as { rows: Array<{ db: string; sum_val: number }> };
    expect(mariaBody.rows[0].db).toBe("pamdb");

    // 2. Live Redis (ce-redis:6379) + FLUSHALL policy block
    const redis = await createAndStart({
      name: `live-redis-${suffix}`,
      resourceType: "redis",
      host: "ce-redis",
      port: 6379,
      username: "default",
      password: ""
    });
    expect(redis.hb.healthy).toBe(true);
    const redisPing = await page.request.post(
      `${BASE_URL}/api/v1/ce/pam/sessions/${redis.session.id}/sql`,
      { headers: authHeaders, data: { sql: "PING" } }
    );
    expect(redisPing.ok()).toBeTruthy();
    const redisPingBody = (await redisPing.json()) as { rows: Array<{ reply: string }> };
    expect(redisPingBody.rows[0].reply).toBe("PONG");

    const redisBlocked = await page.request.post(
      `${BASE_URL}/api/v1/ce/pam/sessions/${redis.session.id}/sql`,
      { headers: authHeaders, data: { sql: "FLUSHALL" } }
    );
    expect(redisBlocked.status()).toBe(403);

    // 3. Live MongoDB (ce-mongo:27017) + dropDatabase policy block
    const mongo = await createAndStart({
      name: `live-mongo-${suffix}`,
      resourceType: "mongodb",
      host: "ce-mongo",
      port: 27017,
      connectionConfig: { database: "admin" },
      username: "pamroot",
      password: "PamMongoPassword123!"
    });
    expect(mongo.hb.healthy).toBe(true);
    const mongoPing = await page.request.post(
      `${BASE_URL}/api/v1/ce/pam/sessions/${mongo.session.id}/sql`,
      { headers: authHeaders, data: { sql: '{"ping": 1}' } }
    );
    expect(mongoPing.ok()).toBeTruthy();
    const mongoBlocked = await page.request.post(
      `${BASE_URL}/api/v1/ce/pam/sessions/${mongo.session.id}/sql`,
      { headers: authHeaders, data: { sql: '{"dropDatabase": 1}' } }
    );
    expect(mongoBlocked.status()).toBe(403);

    // 4. Live ClickHouse (ce-clickhouse:8123)
    const ch = await createAndStart({
      name: `live-clickhouse-${suffix}`,
      resourceType: "clickhouse",
      host: "ce-clickhouse",
      port: 8123,
      connectionConfig: { scheme: "http", database: "default" },
      username: "pamch",
      password: "PamChPassword123!"
    });
    expect(ch.hb.healthy).toBe(true);
    const chSql = await page.request.post(
      `${BASE_URL}/api/v1/ce/pam/sessions/${ch.session.id}/sql`,
      { headers: authHeaders, data: { sql: "SELECT currentDatabase() AS db, 42 AS answer" } }
    );
    expect(chSql.ok()).toBeTruthy();
    const chBody = (await chSql.json()) as { rows: Array<{ db: string; answer: number }> };
    expect(chBody.rows[0].db).toBe("default");
    expect(chBody.rows[0].answer).toBe(42);

    // 5. Live Web Reverse Proxy (pointing to live ClickHouse HTTP /ping endpoint)
    const webRes = await createAndStart({
      name: `live-web-console-${suffix}`,
      resourceType: "web",
      host: "ce-clickhouse",
      port: 8123,
      connectionConfig: { scheme: "http", basePath: "" },
      username: "pamch",
      password: "PamChPassword123!"
    });
    expect(webRes.hb.healthy).toBe(true);
    expect(webRes.webProxyPath).toContain(`/api/v1/ce/pam/web-proxy/${webRes.session.id}`);
    const proxyResp = await page.request.get(
      `${BASE_URL}/api/v1/ce/pam/web-proxy/${webRes.session.id}/ping`,
      { headers: authHeaders }
    );
    expect(proxyResp.ok()).toBeTruthy();
    expect(await proxyResp.text()).toContain("Ok.");

    // 6. Register Kubernetes, CUBRID, and MSSQL resources & verify Kubernetes policy + UI listing
    const k8s = await createAndStart({
      name: `k8s-prod-cluster-${suffix}`,
      resourceType: "kubernetes",
      host: "ce-clickhouse",
      port: 8123,
      connectionConfig: { scheme: "http" },
      username: "k8s-admin",
      token: "k8s-bearer-demo-token"
    });
    const k8sBlocked = await page.request.post(
      `${BASE_URL}/api/v1/ce/pam/sessions/${k8s.session.id}/sql`,
      { headers: authHeaders, data: { sql: "DELETE /api/v1/namespaces/production" } }
    );
    expect(k8sBlocked.status()).toBe(403);

    const cubrid = await createAndStart({
      name: `cubrid-broker-${suffix}`,
      resourceType: "cubrid",
      host: "ce-cubrid",
      port: 33000,
      connectionConfig: { database: "demodb" },
      username: "dba",
      password: ""
    });
    expect(cubrid.hb.healthy).toBe(true);
    const cubridExec = await page.request.post(
      `${BASE_URL}/api/v1/ce/pam/sessions/${cubrid.session.id}/sql`,
      { headers: authHeaders, data: { sql: "SELECT 1 FROM db_root;" } }
    );
    expect(cubridExec.ok()).toBeTruthy();

    const mssql = await createAndStart({
      name: `mssql-erp-${suffix}`,
      resourceType: "mssql",
      host: "ce-mssql",
      port: 1433,
      connectionConfig: { database: "master", ssl: true },
      tlsRejectUnauthorized: false,
      username: "sa",
      password: "PamMssqlPassword123!"
    });
    expect(mssql.hb.healthy).toBe(true);
    const mssqlQuery = await page.request.post(
      `${BASE_URL}/api/v1/ce/pam/sessions/${mssql.session.id}/sql`,
      { headers: authHeaders, data: { sql: "SELECT DB_NAME() AS db, 100 + 23 AS total;" } }
    );
    expect(mssqlQuery.ok()).toBeTruthy();
    const mssqlBody = (await mssqlQuery.json()) as {
      rows: Array<{ db: string; total: number }>;
    };
    expect(mssqlBody.rows[0].db).toBe("master");
    expect(mssqlBody.rows[0].total).toBe(123);

    // 7. Open PAM UI and capture multi-DB & K8s inventory screenshot
    await page.goto(`${BASE_URL}/organizations/${orgId}/pam/accounts`, {
      waitUntil: "networkidle"
    });
    const workspace = page.getByTestId("ce-pam-workspace");
    await workspace.waitFor({ state: "visible", timeout: 20_000 });
    await expect(workspace.getByTestId("ce-pam-resources-list")).toContainText(
      `live-clickhouse-${suffix}`,
      { timeout: 15_000 }
    );
    await expect(workspace.getByTestId("ce-pam-resources-list")).toContainText(
      `live-mariadb-${suffix}`
    );
    await expect(workspace.getByTestId("ce-pam-resources-list")).toContainText(
      `live-redis-${suffix}`
    );
    await expect(workspace.getByTestId("ce-pam-resources-list")).toContainText(
      `live-mongo-${suffix}`
    );
    await expect(workspace.getByTestId("ce-pam-resources-list")).toContainText(
      `k8s-prod-cluster-${suffix}`
    );
    await expect(workspace.getByTestId("ce-pam-resources-list")).toContainText(
      `cubrid-broker-${suffix}`
    );

    await workspace.scrollIntoViewIfNeeded();
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "07-pam-multi-db-and-k8s.png"),
      fullPage: false
    });
  });

  test("verifies v1.5 additions: Data Explorer schema tree, Asciicast timeline player, sidebar pages (Templates/Discovery/Audit/Posture), and live OpenLDAP Discovery", async ({
    page
  }) => {
    fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
    const suffix = Date.now().toString().slice(-6);

    await loginAsAdmin(page);
    const { userToken, orgId } = await getAuthContext(page);
    const authHeaders = { Authorization: `Bearer ${userToken}` };

    // 1. Create Postgres account + session to verify Data Explorer & Asciicast Timeline Player
    const rRes = await page.request.post(`${BASE_URL}/api/v1/ce/pam/resources`, {
      headers: authHeaders,
      data: {
        name: `explorer-pg-${suffix}`,
        resourceType: "postgres",
        host: "ce-db",
        port: 5432,
        connectionConfig: { database: "infisical" }
      }
    });
    expect(rRes.ok()).toBeTruthy();
    const { resource } = (await rRes.json()) as { resource: { id: string } };

    const aRes = await page.request.post(`${BASE_URL}/api/v1/ce/pam/accounts`, {
      headers: authHeaders,
      data: {
        resourceId: resource.id,
        name: `explorer-acc-${suffix}`,
        username: "infisical",
        authType: "password",
        credentials: { password: "infisical" },
        requireApproval: false
      }
    });
    expect(aRes.ok()).toBeTruthy();
    const { account } = (await aRes.json()) as { account: { id: string } };

    await page.goto(`${BASE_URL}/organizations/${orgId}/pam/accounts`, {
      waitUntil: "networkidle"
    });
    const workspace = page.getByTestId("ce-pam-workspace");
    await workspace.waitFor({ state: "visible", timeout: 20_000 });

    // Folder creation UI
    await workspace.getByTestId("ce-pam-folder-input").fill(`prod-tier-${suffix}`);
    await workspace.getByTestId("ce-pam-create-folder-btn").click();
    await expect(workspace.getByTestId("ce-pam-folder-filter")).toContainText(`prod-tier-${suffix}`, {
      timeout: 15_000
    });

    // Launch session -> Data Explorer auto-discovers Postgres schema tables -> click run -> Table grid + Asciicast Player
    await workspace.getByTestId(`ce-pam-connect-web-${account.id}`).click();
    const explorer = workspace.getByTestId("ce-pam-data-explorer");
    await expect(explorer).toBeVisible({ timeout: 15_000 });
    await expect(explorer.getByTestId("ce-pam-schema-tree")).toContainText("ce_pam_resources", {
      timeout: 15_000
    });
    await explorer.getByTestId("ce-pam-explorer-run-btn").click();
    await expect(explorer.getByTestId("ce-pam-explorer-table")).toContainText("infisical", {
      timeout: 15_000
    });

    await workspace.getByTestId("ce-pam-save-recording-btn").click();
    await expect(workspace.getByTestId("ce-pam-asciicast-player")).toBeVisible({ timeout: 15_000 });

    await explorer.scrollIntoViewIfNeeded();
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "08-pam-data-explorer-and-player.png"),
      fullPage: false
    });

    // 2. Sidebar Templates Page
    await page.goto(`${BASE_URL}/organizations/${orgId}/pam/templates`, {
      waitUntil: "networkidle"
    });
    const tplSec = page.getByTestId("ce-pam-templates-section");
    await expect(tplSec).toBeVisible({ timeout: 20_000 });
    await tplSec.getByTestId("ce-pam-tpl-name").fill(`Prod Postgres Template ${suffix}`);
    await tplSec.getByTestId("ce-pam-tpl-create-btn").click();
    await expect(tplSec.getByTestId("ce-pam-tpl-list")).toContainText(
      `Prod Postgres Template ${suffix}`,
      { timeout: 15_000 }
    );
    await tplSec.scrollIntoViewIfNeeded();
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "09-pam-templates-page.png"),
      fullPage: false
    });

    // 3. Sidebar Discovery Page -> live OpenLDAP (ce-openldap:1389) discovery scan
    await page.goto(`${BASE_URL}/organizations/${orgId}/pam/discovery`, {
      waitUntil: "networkidle"
    });
    const discSec = page.getByTestId("ce-pam-discovery-page-section");
    await expect(discSec).toBeVisible({ timeout: 20_000 });
    await discSec.getByTestId("ce-pam-disc-page-name").fill(`OpenLDAP Dir ${suffix}`);
    await discSec.getByTestId("ce-pam-disc-page-provider").selectOption("ldap");
    await discSec.getByTestId("ce-pam-disc-page-target").fill("ldap://infisical-ce-openldap:1389");
    await discSec.getByTestId("ce-pam-disc-page-scan-btn").click();
    await expect(discSec.getByTestId("ce-pam-disc-page-assets")).toContainText("LDAP ", {
      timeout: 15_000
    });
    await discSec.scrollIntoViewIfNeeded();
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "10-pam-ldap-discovery-live.png"),
      fullPage: false
    });

    // 4. Sidebar Audit Logs & Access Control (Posture) Pages
    await page.goto(`${BASE_URL}/organizations/${orgId}/pam/audit-logs`, {
      waitUntil: "networkidle"
    });
    await expect(page.getByTestId("ce-pam-audit-section")).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId("ce-pam-export-csv-link")).toBeVisible();

    await page.keyboard.press("Escape");
    await page.getByText("Access Control").first().click({ force: true });
    await expect(page.getByTestId("ce-pam-posture-page-section")).toBeVisible({ timeout: 20_000 });
  });
});
