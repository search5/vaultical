import fs from "node:fs";
import path from "node:path";
import { expect, test } from "@playwright/test";

const BASE_URL = process.env.CE_E2E_BASE_URL || "http://localhost:8088";
const SCREENSHOT_DIR = path.resolve(__dirname, "../screenshots/secret-versioning");

test.describe("CE Secret Versioning E2E", () => {
  test.beforeAll(() => {
    fs.rmSync(SCREENSHOT_DIR, { recursive: true, force: true });
    fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
  });

  test("verifies secret version diff, atomic rollback, retention policy, and captures screenshots", async ({
    page
  }) => {
    const email = "ce-admin@infisical.local";
    const password = "CeStrongPassword123!";

    // 1. Navigate to /admin/signup (Wait for Vite initial load)
    await page.goto(`${BASE_URL}/admin/signup`, { waitUntil: "domcontentloaded" });
    await page.waitForSelector('input[type="email"], input[name="email"], input[type="password"]', {
      timeout: 45_000
    });

    if (page.url().includes("/admin/signup")) {
      await page.getByRole("textbox", { name: "First Name" }).fill("CE");
      await page.getByRole("textbox", { name: "Last Name" }).fill("Admin");
      await page.getByRole("textbox", { name: "Email" }).fill(email);
      await page.getByRole("textbox", { name: "Password", exact: true }).fill(password);
      const confirmPw = page.getByRole("textbox", { name: "Confirm Password" });
      if (await confirmPw.isVisible().catch(() => false)) {
        await confirmPw.fill(password);
      }

      await page.screenshot({
        path: path.join(SCREENSHOT_DIR, "01-admin-signup.png"),
        fullPage: true
      });
      await page.getByRole("button", { name: /Continue|Sign up|Create/i }).first().click();

      // Complete remaining admin signup steps if shown (e.g. organization name / skip steps)
      for (let step = 0; step < 5; step += 1) {
        if (!page.url().includes("/admin/signup")) break;
        await page.waitForTimeout(1000);
        const orgInput = page.locator('input[name="organizationName"], input[placeholder*="Organization" i]').first();
        if (await orgInput.isVisible().catch(() => false)) {
          await orgInput.fill("CE Test Org");
        }
        const nextBtn = page
          .getByRole("button", { name: /Continue|Create|Finish|Skip|Done|Get Started/i })
          .first();
        if (await nextBtn.isVisible().catch(() => false)) {
          await nextBtn.click();
        }
      }
      await page.waitForURL((url) => !url.pathname.includes("/admin/signup"), { timeout: 30_000 });
    } else if (page.url().includes("/login")) {
      await page.locator('input[type="email"], input[name="email"], input[type="text"]').first().fill(email);
      const pwInput = page.locator('input[type="password"]').first();
      if (await pwInput.isVisible().catch(() => false)) {
        await pwInput.fill(password);
        await page.locator('button[type="submit"]').first().click();
      } else {
        await page.locator('button[type="submit"]').first().click();
        await pwInput.waitFor({ timeout: 15_000 });
        await pwInput.fill(password);
        await page.locator('button[type="submit"]').first().click();
      }
      await page.waitForURL((url) => !url.pathname.includes("/login"), { timeout: 30_000 });
    }

    // 2. Obtain bearer token via browser session refresh cookie
    const tokenRes = await page.request.post(`${BASE_URL}/api/v1/auth/token`);
    expect(tokenRes.ok(), `POST /api/v1/auth/token failed: ${tokenRes.status()}`).toBeTruthy();
    const { token: userToken } = (await tokenRes.json()) as { token: string };
    expect(userToken).toBeTruthy();

    // 3. Get or select organization
    const orgsRes = await page.request.get(`${BASE_URL}/api/v1/organization`, {
      headers: { Authorization: `Bearer ${userToken}` }
    });
    expect(orgsRes.ok(), `GET /api/v1/organization failed: ${orgsRes.status()}`).toBeTruthy();
    const orgsBody = (await orgsRes.json()) as { organizations: Array<{ id: string }> };
    const orgId = orgsBody.organizations[0].id;

    const selectOrgRes = await page.request.post(`${BASE_URL}/api/v3/auth/select-organization`, {
      headers: { Authorization: `Bearer ${userToken}` },
      data: { organizationId: orgId }
    });
    expect(selectOrgRes.ok(), `select-organization failed: ${selectOrgRes.status()}`).toBeTruthy();
    const { token: orgToken } = (await selectOrgRes.json()) as { token: string };
    const authHeaders = { Authorization: `Bearer ${orgToken}` };

    // 4. Create project and secret v1 -> v2
    const projectName = `ce-ver-proj-${Date.now()}`;
    const createProjectRes = await page.request.post(`${BASE_URL}/api/v2/workspace`, {
      headers: authHeaders,
      data: {
        projectName,
        type: "secret-manager"
      }
    });
    expect(createProjectRes.ok(), `Create project failed: ${createProjectRes.status()}`).toBeTruthy();
    const { project } = (await createProjectRes.json()) as {
      project: { id: string; slug: string };
    };

    const secretKey = "CE_VERSION_DEMO";
    const createSecretRes = await page.request.post(`${BASE_URL}/api/v3/secrets/raw/${secretKey}`, {
      headers: authHeaders,
      data: {
        workspaceId: project.id,
        environment: "dev",
        secretPath: "/",
        secretValue: "initial-value-v1",
        secretComment: "first version",
        type: "shared"
      }
    });
    expect(createSecretRes.ok(), `Create secret v1 failed: ${createSecretRes.status()}`).toBeTruthy();
    const createdBody = (await createSecretRes.json()) as { secret: { id: string } };
    const secretId = createdBody.secret.id;

    const updateSecretRes = await page.request.patch(`${BASE_URL}/api/v3/secrets/raw/${secretKey}`, {
      headers: authHeaders,
      data: {
        workspaceId: project.id,
        environment: "dev",
        secretPath: "/",
        secretValue: "updated-value-v2",
        secretComment: "second version",
        type: "shared"
      }
    });
    expect(updateSecretRes.ok(), `Update secret v2 failed: ${updateSecretRes.status()}`).toBeTruthy();

    // 5. Verify CE v1 & v4 Diff APIs directly
    const diffRes = await page.request.get(
      `${BASE_URL}/api/v1/ce/secret-versions/${secretId}/diff?fromVersion=1&toVersion=2`,
      { headers: authHeaders }
    );
    expect(diffRes.ok(), `CE v1 diff failed: ${diffRes.status()}`).toBeTruthy();
    const diffJson = (await diffRes.json()) as {
      diff: {
        valueChanged: boolean;
        commentChanged: boolean;
        from: { value: string };
        to: { value: string };
      };
    };
    expect(diffJson.diff.valueChanged).toBe(true);
    expect(diffJson.diff.commentChanged).toBe(true);
    expect(diffJson.diff.from.value).toBe("initial-value-v1");
    expect(diffJson.diff.to.value).toBe("updated-value-v2");

    const v4DiffRes = await page.request.get(
      `${BASE_URL}/api/v4/ce/secrets/${secretId}/versions/diff?fromVersion=1&toVersion=2`,
      { headers: authHeaders }
    );
    expect(v4DiffRes.ok(), `CE v4 diff failed: ${v4DiffRes.status()}`).toBeTruthy();

    // 6. Complete onboarding wizard if redirected, then open Secret Manager Overview
    await page.goto(
      `${BASE_URL}/organizations/${orgId}/projects/secret-management/${project.id}/overview`
    );
    for (let step = 0; step < 5; step += 1) {
      await page.waitForTimeout(1000);
      const hasProgressbar = await page.getByRole("progressbar").isVisible().catch(() => false);
      if (!hasProgressbar) break;
      const continueBtn = page
        .getByRole("button", { name: /Continue|Finish|Complete|Get Started|Skip/i })
        .first();
      if (await continueBtn.isVisible().catch(() => false)) {
        await continueBtn.click();
      }
    }
    if (!page.url().includes(`/projects/secret-management/${project.id}/overview`)) {
      await page.goto(
        `${BASE_URL}/organizations/${orgId}/projects/secret-management/${project.id}/overview`
      );
    }
    await expect(
      page.getByRole("textbox", { name: "Secret name", exact: true }).first()
    ).toHaveValue(secretKey, { timeout: 25_000 });
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "02-secrets-overview.png"),
      fullPage: true
    });

    // Open More secret actions menu -> Version History
    await page.getByRole("textbox", { name: "Secret name", exact: true }).first().hover();
    await page.getByRole("button", { name: "More secret actions" }).first().click({ force: true });
    const versionMenuItem = page
      .getByRole("menuitem", { name: /Version History|History|Versions|Details/i })
      .first();
    if (await versionMenuItem.isVisible({ timeout: 5000 }).catch(() => false)) {
      await versionMenuItem.click();
    }

    const historyTab = page.getByRole("tab", { name: /history|version/i }).first();
    if (await historyTab.isVisible({ timeout: 5000 }).catch(() => false)) {
      await historyTab.click();
    }

    const compareBtn = page.getByRole("button", { name: /Compare v1 with v2/i }).first();
    await expect(compareBtn).toBeVisible({ timeout: 15_000 });
    await compareBtn.click();
    const diffPanel = page.getByTestId("secret-version-diff-1");
    await expect(diffPanel).toBeVisible();
    await expect(diffPanel.getByRole("button", { name: "Show diff values" })).toBeVisible();
    await expect(diffPanel.getByText("initial-value-v1")).toHaveCount(0);
    await expect(diffPanel.getByText("updated-value-v2")).toHaveCount(0);
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "03a-version-history-diff-masked.png"),
      fullPage: true
    });

    await diffPanel.getByRole("button", { name: "Show diff values" }).click();
    await expect(diffPanel.getByText("initial-value-v1")).toBeVisible();
    await expect(diffPanel.getByText("updated-value-v2")).toBeVisible();
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "03b-version-history-diff-revealed.png"),
      fullPage: true
    });

    // 7. Click Restore Version v1 in UI -> creates v3 with v1 value
    await page.getByLabel("Restore version v1").click();
    await page.getByRole("button", { name: /^Restore$/ }).click();
    await expect(page.getByText(/Secret restored to version 1 \(now v3\)/i)).toBeVisible({
      timeout: 10_000
    });

    // Click Redact Version v2 in UI -> marks v2 as Redacted
    await page.getByLabel("Redact version v2").click();
    await page.getByRole("button", { name: /^Redact$/ }).click();
    await expect(page.getByText(/The secret value has been redacted successfully/i)).toBeVisible({
      timeout: 10_000
    });
    await expect(page.getByText("Redacted", { exact: true }).first()).toBeVisible();
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "03c-version-history-restored-and-redacted.png"),
      fullPage: true
    });

    // 8. Project Settings -> Policies tab -> Secret Version Retention Policy UI
    await page.goto(
      `${BASE_URL}/organizations/${orgId}/projects/secret-management/${project.id}/settings?selectedTab=tab-secret-policies`
    );
    const retentionCard = page.getByTestId("secret-version-retention-section");
    await expect(retentionCard).toBeVisible({ timeout: 25_000 });
    await page.locator("#ce-max-versions").fill("2");
    await page.locator("#ce-retention-days").fill("30");
    await retentionCard.getByRole("button", { name: /Save Retention Policy/i }).click();
    await expect(page.getByText(/Secret version retention policy updated/i)).toBeVisible({
      timeout: 10_000
    });
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "04-retention-policy-settings.png"),
      fullPage: true
    });

    // 9. Verify retention policy persisted via v4 public API and auto-pruning works on normal secret update
    const policyRes = await page.request.get(
      `${BASE_URL}/api/v4/ce/projects/${project.id}/secret-version-retention`,
      { headers: authHeaders }
    );
    expect(policyRes.ok()).toBeTruthy();
    const policyJson = (await policyRes.json()) as {
      retentionPolicy: { maxVersions: number | null; retentionDays: number | null };
    };
    expect(policyJson.retentionPolicy.maxVersions).toBe(2);
    expect(policyJson.retentionPolicy.retentionDays).toBe(30);

    // Normal secret update (v3 -> v4) should automatically enforce maxVersions=2
    const updateAfterPolicyRes = await page.request.patch(
      `${BASE_URL}/api/v3/secrets/raw/${secretKey}`,
      {
        headers: authHeaders,
        data: {
          workspaceId: project.id,
          environment: "dev",
          secretPath: "/",
          secretValue: "auto-pruned-value-v4",
          secretComment: "fourth version",
          type: "shared"
        }
      }
    );
    expect(updateAfterPolicyRes.ok()).toBeTruthy();

    const versionsAfterPruneRes = await page.request.get(
      `${BASE_URL}/api/v4/ce/secrets/${secretId}/versions?offset=0&limit=20`,
      { headers: authHeaders }
    );
    expect(versionsAfterPruneRes.ok()).toBeTruthy();
    const versionsAfterPrune = (await versionsAfterPruneRes.json()) as {
      secretVersions: Array<{ version: number }>;
    };
    expect(versionsAfterPrune.secretVersions.length).toBe(2);
    expect(versionsAfterPrune.secretVersions.map((v) => v.version).sort((a, b) => a - b)).toEqual([
      3, 4
    ]);
  });
});
