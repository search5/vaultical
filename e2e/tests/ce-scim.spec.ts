import fs from "node:fs";
import path from "node:path";
import { expect, test } from "@playwright/test";

const BASE_URL = process.env.CE_E2E_BASE_URL || "http://localhost:8088";
const SCREENSHOT_DIR = path.resolve(__dirname, "../screenshots/scim");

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

const getOrgId = async (page: import("@playwright/test").Page) => {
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
  return organizations[0].id;
};

test.describe("CE SCIM 2.0 Provisioning E2E", () => {
  test("creates SCIM token, provisions users and groups via RFC 7644 SCIM 2.0, verifies UI and events, revokes token and confirms 401", async ({
    page
  }) => {
    fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
    const suffix = Date.now().toString().slice(-6);
    const scimEmail = `scim-user-${suffix}@scim-e2e.example`;
    const scimGroupName = `SCIM Platform ${suffix}`;

    // 1. Admin login and navigate to Organization Settings -> Provisioning
    await loginAsAdmin(page);
    const orgId = await getOrgId(page);

    await page.goto(
      `${BASE_URL}/organizations/${orgId}/settings?selectedTab=provisioning-settings`,
      { waitUntil: "networkidle" }
    );
    const scimSection = page.getByTestId("ce-scim-section");
    await scimSection.waitFor({ state: "visible", timeout: 20_000 });
    await scimSection.scrollIntoViewIfNeeded();

    // 2. Generate a new SCIM Bearer token in UI
    await scimSection.getByTestId("ce-scim-description-input").fill(`E2E SCIM Token ${suffix}`);
    await scimSection.getByTestId("ce-scim-ttl-input").fill("30");
    await scimSection.getByTestId("ce-scim-create-token-btn").click();

    const newTokenBanner = scimSection.getByTestId("ce-scim-new-token-banner");
    await expect(newTokenBanner).toBeVisible({ timeout: 15_000 });
    const rawScimToken = (
      await scimSection.getByTestId("ce-scim-new-token-value").textContent()
    )?.trim();
    expect(rawScimToken).toBeTruthy();
    expect(rawScimToken!.startsWith("scim_ce_")).toBe(true);

    await scimSection.scrollIntoViewIfNeeded();
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "01-org-ce-scim-token-created.png"),
      fullPage: false
    });

    const scimHeaders = {
      Authorization: `Bearer ${rawScimToken}`,
      "Content-Type": "application/scim+json"
    };

    // 3. Discovery endpoints
    const spcRes = await page.request.get(`${BASE_URL}/api/v1/ce/scim/v2/ServiceProviderConfig`, {
      headers: { Authorization: `Bearer ${rawScimToken}` }
    });
    expect(spcRes.status()).toBe(200);
    expect(spcRes.headers()["content-type"]).toContain("application/scim+json");
    const spcBody = (await spcRes.json()) as { patch: { supported: boolean } };
    expect(spcBody.patch.supported).toBe(true);

    // 4. POST /Users -> 201 Created
    const createUserRes = await page.request.post(`${BASE_URL}/api/v1/ce/scim/v2/Users`, {
      headers: scimHeaders,
      data: {
        schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
        externalId: `ext-user-${suffix}`,
        userName: scimEmail,
        name: { givenName: "Scim", familyName: "Tester" },
        active: true
      }
    });
    expect(createUserRes.status()).toBe(201);
    const createdUser = (await createUserRes.json()) as { id: string; userName: string; active: boolean };
    expect(createdUser.userName).toBe(scimEmail);
    expect(createdUser.active).toBe(true);

    // Duplicate POST /Users -> 409 Conflict (uniqueness)
    const dupUserRes = await page.request.post(`${BASE_URL}/api/v1/ce/scim/v2/Users`, {
      headers: scimHeaders,
      data: { userName: scimEmail }
    });
    expect(dupUserRes.status()).toBe(409);

    // GET /Users?filter=userName eq "..."
    const filterUserRes = await page.request.get(
      `${BASE_URL}/api/v1/ce/scim/v2/Users?filter=${encodeURIComponent(`userName eq "${scimEmail}"`)}`,
      { headers: { Authorization: `Bearer ${rawScimToken}` } }
    );
    expect(filterUserRes.status()).toBe(200);
    const filterUserBody = (await filterUserRes.json()) as {
      totalResults: number;
      Resources: Array<{ id: string }>;
    };
    expect(filterUserBody.totalResults).toBe(1);
    expect(filterUserBody.Resources[0].id).toBe(createdUser.id);

    // 5. POST /Groups -> 201 Created, then PATCH /Groups/:id to add member
    const createGroupRes = await page.request.post(`${BASE_URL}/api/v1/ce/scim/v2/Groups`, {
      headers: scimHeaders,
      data: {
        schemas: ["urn:ietf:params:scim:schemas:core:2.0:Group"],
        externalId: `ext-group-${suffix}`,
        displayName: scimGroupName,
        members: []
      }
    });
    expect(createGroupRes.status()).toBe(201);
    const createdGroup = (await createGroupRes.json()) as { id: string; displayName: string };

    const patchGroupRes = await page.request.patch(
      `${BASE_URL}/api/v1/ce/scim/v2/Groups/${createdGroup.id}`,
      {
        headers: scimHeaders,
        data: {
          schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
          Operations: [{ op: "add", path: "members", value: [{ value: createdUser.id }] }]
        }
      }
    );
    expect(patchGroupRes.status()).toBe(200);
    const patchedGroup = (await patchGroupRes.json()) as {
      members: Array<{ value: string; display: string }>;
    };
    expect(patchedGroup.members.some((m) => m.value === createdUser.id)).toBe(true);

    // PATCH /Users/:id -> deactivate then reactivate
    const deactivateRes = await page.request.patch(
      `${BASE_URL}/api/v1/ce/scim/v2/Users/${createdUser.id}`,
      {
        headers: scimHeaders,
        data: {
          schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
          Operations: [{ op: "replace", path: "active", value: false }]
        }
      }
    );
    expect(deactivateRes.status()).toBe(200);
    expect(((await deactivateRes.json()) as { active: boolean }).active).toBe(false);

    // 6. Verify provisioned CE Group and member in Organization Access Control -> Groups UI
    await page.goto(`${BASE_URL}/organizations/${orgId}/access-management?selectedTab=groups`, {
      waitUntil: "networkidle"
    });
    await expect(page.getByTestId("ce-groups-list").getByText(scimGroupName).first()).toBeVisible({
      timeout: 20_000
    });
    await page.getByTestId("ce-groups-list").getByText(scimGroupName).first().click();
    await expect(page.getByTestId("ce-group-members").getByText(scimEmail)).toBeVisible({
      timeout: 15_000
    });
    await page.getByTestId("ce-group-members").scrollIntoViewIfNeeded();
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "02-scim-provisioned-group-members.png"),
      fullPage: false
    });

    // Clean up provisioned SCIM group and user via DELETE /Groups/:id and DELETE /Users/:id
    const delGroupRes = await page.request.delete(
      `${BASE_URL}/api/v1/ce/scim/v2/Groups/${createdGroup.id}`,
      { headers: { Authorization: `Bearer ${rawScimToken}` } }
    );
    expect(delGroupRes.status()).toBe(204);

    const delUserRes = await page.request.delete(
      `${BASE_URL}/api/v1/ce/scim/v2/Users/${createdUser.id}`,
      { headers: { Authorization: `Bearer ${rawScimToken}` } }
    );
    expect(delUserRes.status()).toBe(204);

    // 7. Return to Provisioning tab and verify CE SCIM Events log
    await page.goto(
      `${BASE_URL}/organizations/${orgId}/settings?selectedTab=provisioning-settings`,
      { waitUntil: "networkidle" }
    );
    const eventsSection = page.getByTestId("ce-scim-events-section");
    await eventsSection.waitFor({ state: "visible", timeout: 20_000 });
    await eventsSection.scrollIntoViewIfNeeded();
    await expect(eventsSection.getByTestId("ce-scim-events-list")).toContainText(scimEmail, {
      timeout: 15_000
    });
    await expect(eventsSection.getByTestId("ce-scim-events-list")).toContainText(scimGroupName, {
      timeout: 15_000
    });
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "03-scim-events-log.png"),
      fullPage: false
    });

    // 8. Revoke token and verify 401 SCIM Error on subsequent request
    await scimSection.scrollIntoViewIfNeeded();
    const tokenRow = scimSection.locator("tr", { hasText: `E2E SCIM Token ${suffix}` }).first();
    await expect(tokenRow).toBeVisible({ timeout: 10_000 });
    await tokenRow.getByRole("button", { name: "Revoke" }).click();
    await expect(tokenRow).toBeHidden({ timeout: 15_000 });

    const revokedRes = await page.request.get(`${BASE_URL}/api/v1/ce/scim/v2/Users`, {
      headers: { Authorization: `Bearer ${rawScimToken}` }
    });
    expect(revokedRes.status()).toBe(401);
    const revokedBody = (await revokedRes.json()) as { schemas: string[]; status: string };
    expect(revokedBody.schemas).toContain("urn:ietf:params:scim:api:messages:2.0:Error");
    expect(revokedBody.status).toBe("401");

    await scimSection.scrollIntoViewIfNeeded();
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "04-scim-token-revoked.png"),
      fullPage: false
    });
  });
});
