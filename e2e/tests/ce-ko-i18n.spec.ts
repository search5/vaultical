import fs from "node:fs";
import path from "node:path";
import { expect, test } from "@playwright/test";

const BASE_URL = process.env.CE_E2E_BASE_URL || "http://localhost:8088";
const SCREENSHOT_DIR = path.resolve(__dirname, "../screenshots/ko-i18n");

test.describe("CE Korean (ko) i18n UI Verification", () => {
  test("renders stages 1-6 CE UI in Korean when lang=ko", async ({ page }) => {
    fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });

    // Set Korean locale in localStorage before page scripts run
    await page.addInitScript(() => {
      window.localStorage.setItem("lang", "ko");
    });

    await page.goto(`${BASE_URL}/login`, { waitUntil: "networkidle" });
    await page.locator('input[type="email"], input[name="email"]').first().fill("ce-admin@infisical.local");
    await page.locator('input[type="password"]').first().fill("CeStrongPassword123!");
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

    const tokenRes = await page.request.post(`${BASE_URL}/api/v1/auth/token`);
    const { token: userToken } = (await tokenRes.json()) as { token: string };
    const orgsRes = await page.request.get(`${BASE_URL}/api/v1/organization`, {
      headers: { Authorization: `Bearer ${userToken}` }
    });
    const { organizations } = (await orgsRes.json()) as { organizations: Array<{ id: string }> };
    const orgId = organizations[0].id;

    // 1. SSO tab (OAuth2 / SAML / LDAP) in Korean
    await page.goto(`${BASE_URL}/organizations/${orgId}/settings?selectedTab=sso-settings`, {
      waitUntil: "networkidle"
    });
    const ldapSection = page.getByTestId("ce-ldap-sso-section");
    await ldapSection.waitFor({ state: "visible", timeout: 20_000 });
    await ldapSection.scrollIntoViewIfNeeded();
    await expect(ldapSection).toContainText("연결 테스트", { timeout: 15_000 });
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "01-ko-sso-ldap-settings.png"),
      fullPage: false
    });

    // 2. Provisioning tab (SCIM 2.0) in Korean
    await page.goto(
      `${BASE_URL}/organizations/${orgId}/settings?selectedTab=provisioning-settings`,
      { waitUntil: "networkidle" }
    );
    const scimSection = page.getByTestId("ce-scim-section");
    await scimSection.waitFor({ state: "visible", timeout: 20_000 });
    await scimSection.scrollIntoViewIfNeeded();
    await expect(scimSection).toContainText("SCIM 토큰 생성", { timeout: 15_000 });
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "02-ko-scim-provisioning.png"),
      fullPage: false
    });
  });
});
