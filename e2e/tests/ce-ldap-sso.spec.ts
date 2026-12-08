import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { expect, test } from "@playwright/test";

const backendRequire = createRequire(path.resolve(__dirname, "../../backend/package.json"));
const ldap = backendRequire("@infisical/ldapjs") as {
  createServer: () => {
    bind: (
      dn: string,
      handler: (
        req: { dn: { toString: () => string }; credentials: string },
        res: { end: () => void },
        next: (err?: unknown) => void
      ) => void
    ) => void;
    search: (
      dn: string,
      handler: (
        req: { filter: { matches: (obj: Record<string, unknown>) => boolean } },
        res: {
          send: (entry: { dn: string; attributes: Record<string, string | string[]> }) => void;
          end: () => void;
        },
        next: (err?: unknown) => void
      ) => void
    ) => void;
    listen: (port: number, host: string, cb: () => void) => void;
    address: () => { port: number };
    close: (cb?: () => void) => void;
  };
  InvalidCredentialsError: new () => Error;
};

const BASE_URL = process.env.CE_E2E_BASE_URL || "http://localhost:8088";
const SCREENSHOT_DIR = path.resolve(__dirname, "../screenshots/ldap-sso");

const ADMIN_EMAIL = "ce-admin@infisical.local";
const ADMIN_PASSWORD = "CeStrongPassword123!";
const SERVICE_BIND_DN = "cn=readonly,dc=example,dc=com";
const SERVICE_BIND_PASS = "LdapServicePass123!";
const USER_SEARCH_BASE = "ou=users,dc=example,dc=com";
const GROUP_SEARCH_BASE = "ou=groups,dc=example,dc=com";

type MockLdapUser = {
  dn: string;
  password: string;
  attributes: {
    objectClass: string[];
    uid: string;
    mail: string;
    givenName: string;
    sn: string;
  };
};

type MockLdapGroup = {
  dn: string;
  attributes: {
    objectClass: string[];
    cn: string;
    member: string[];
    memberUid: string[];
  };
};

const startMockLdapServer = async (users: MockLdapUser[], groups: MockLdapGroup[]) => {
  const server = ldap.createServer();

  server.bind("dc=example,dc=com", (req, res, next) => {
    const reqDn = req.dn.toString().toLowerCase().replace(/\s+/g, "");
    if (
      reqDn === SERVICE_BIND_DN.toLowerCase().replace(/\s+/g, "") &&
      req.credentials === SERVICE_BIND_PASS
    ) {
      res.end();
      return;
    }
    const matchedUser = users.find(
      (u) => u.dn.toLowerCase().replace(/\s+/g, "") === reqDn && u.password === req.credentials
    );
    if (matchedUser) {
      res.end();
      return;
    }
    next(new ldap.InvalidCredentialsError());
  });

  server.search(USER_SEARCH_BASE, (req, res) => {
    for (const user of users) {
      if (req.filter.matches(user.attributes)) {
        res.send({ dn: user.dn, attributes: user.attributes });
      }
    }
    res.end();
  });

  server.search(GROUP_SEARCH_BASE, (req, res) => {
    for (const group of groups) {
      if (req.filter.matches(group.attributes)) {
        res.send({ dn: group.dn, attributes: group.attributes });
      }
    }
    res.end();
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "0.0.0.0", resolve);
  });

  const { port } = server.address();
  return {
    port,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
      })
  };
};

const loginAsAdmin = async (page: import("@playwright/test").Page) => {
  await page.goto(`${BASE_URL}/login`, { waitUntil: "networkidle" });
  const emailInput = page.locator('input[type="email"], input[name="email"]').first();
  await emailInput.waitFor({ state: "visible", timeout: 15_000 });
  await emailInput.fill(ADMIN_EMAIL);
  await page.locator('input[type="password"]').first().fill(ADMIN_PASSWORD);
  await page.locator('button[type="submit"]').first().click();

  await page.waitForURL((url) => !url.pathname.startsWith("/login") || url.pathname.includes("select-organization"), {
    timeout: 20_000
  });
  if (page.url().includes("/login/select-organization")) {
    await page.getByText("CE Test Org").first().click();
    await page.waitForURL(/\/organizations\//, { timeout: 20_000 });
  }
  await expect(page.getByText("CE Test Org").first()).toBeVisible({ timeout: 20_000 });
};

const getOrgInfoAndToken = async (page: import("@playwright/test").Page) => {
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
  const org = organizations[0];
  if (!org) throw new Error("No organizations found for admin");

  const selectOrgRes = await page.request.post(`${BASE_URL}/api/v3/auth/select-organization`, {
    headers: { Authorization: `Bearer ${userToken}` },
    data: { organizationId: org.id }
  });
  expect(selectOrgRes.ok()).toBeTruthy();
  const { token: orgToken } = (await selectOrgRes.json()) as { token: string };
  return { orgId: org.id, orgSlug: org.slug, orgToken };
};

const createCeGroup = async (
  page: import("@playwright/test").Page,
  orgToken: string,
  name: string,
  slug: string
) => {
  const res = await page.request.post(`${BASE_URL}/api/v4/ce/access-control/groups`, {
    headers: { Authorization: `Bearer ${orgToken}` },
    data: { name, slug }
  });
  expect(res.ok()).toBeTruthy();
  const body = (await res.json()) as { group: { id: string; slug: string } };
  return body.group;
};

test.describe("CE LDAP SSO E2E", () => {
  test("configures LDAP SSO, tests connection, logs in via /login/ldap, syncs CE group, rejects bad password and disallowed domain, and deletes config", async ({
    page,
    context
  }) => {
    fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
    const suffix = Date.now().toString().slice(-6);
    const allowedUserEmail = `ldap-dev-${suffix}@allowed-ldap.example`;
    const blockedUserEmail = `blocked-${suffix}@evil-ldap.org`;
    const syncGroupName = `ldap-engineers-${suffix}`;
    let createdGroupId: string | null = null;

    const users: MockLdapUser[] = [
      {
        dn: `uid=ldap-dev,ou=users,dc=example,dc=com`,
        password: "SecretPass123!",
        attributes: {
          objectClass: ["inetOrgPerson", "posixAccount"],
          uid: "ldap-dev",
          mail: allowedUserEmail,
          givenName: "Ldap",
          sn: "Developer"
        }
      },
      {
        dn: `uid=blocked-user,ou=users,dc=example,dc=com`,
        password: "BlockedPass123!",
        attributes: {
          objectClass: ["inetOrgPerson", "posixAccount"],
          uid: "blocked-user",
          mail: blockedUserEmail,
          givenName: "Blocked",
          sn: "User"
        }
      }
    ];
    const groups: MockLdapGroup[] = [
      {
        dn: `cn=${syncGroupName},ou=groups,dc=example,dc=com`,
        attributes: {
          objectClass: ["groupOfNames", "posixGroup"],
          cn: syncGroupName,
          member: ["uid=ldap-dev,ou=users,dc=example,dc=com"],
          memberUid: ["ldap-dev"]
        }
      }
    ];

    const mockLdap = await startMockLdapServer(users, groups);
    const containerLdapUrl = `ldap://host.containers.internal:${mockLdap.port}`;

    try {
      // 1. Admin login & create CE group for LDAP sync
      await loginAsAdmin(page);
      const { orgId, orgSlug, orgToken } = await getOrgInfoAndToken(page);
      const createdGroup = await createCeGroup(page, orgToken, syncGroupName, syncGroupName);
      createdGroupId = createdGroup.id;

      // 2. Navigate to Organization Settings -> SSO and configure CE LDAP
      await page.goto(`${BASE_URL}/organizations/${orgId}/settings?selectedTab=sso-settings`, {
        waitUntil: "networkidle"
      });
      const ldapSection = page.getByTestId("ce-ldap-sso-section");
      await ldapSection.waitFor({ state: "visible", timeout: 15_000 });
      await ldapSection.scrollIntoViewIfNeeded();

      const activeCheckbox = ldapSection.locator("#ce-ldap-active");
      if (!(await activeCheckbox.isChecked())) await activeCheckbox.check();
      const groupSyncCheckbox = ldapSection.locator("#ce-ldap-manage-groups");
      if (!(await groupSyncCheckbox.isChecked())) await groupSyncCheckbox.check();

      await ldapSection.getByTestId("ce-ldap-url-input").fill(containerLdapUrl);
      await ldapSection.getByTestId("ce-ldap-bind-dn-input").fill(SERVICE_BIND_DN);
      await ldapSection.getByTestId("ce-ldap-bind-pass-input").fill(SERVICE_BIND_PASS);
      await ldapSection.getByTestId("ce-ldap-search-base-input").fill(USER_SEARCH_BASE);
      await ldapSection.getByTestId("ce-ldap-allowed-domains-input").fill("allowed-ldap.example");
      await ldapSection.getByTestId("ce-ldap-group-base-input").fill(GROUP_SEARCH_BASE);

      // Test Connection first
      await ldapSection.getByTestId("ce-ldap-test-btn").click();
      await expect(ldapSection.getByTestId("ce-ldap-test-result")).toContainText(
        "Connection Test Passed",
        { timeout: 15_000 }
      );

      // Save configuration
      await ldapSection.getByTestId("ce-ldap-save-btn").click();
      await expect(ldapSection.getByTestId("ce-ldap-status-badge")).toHaveText("Active", {
        timeout: 15_000
      });
      await ldapSection.scrollIntoViewIfNeeded();
      await page.screenshot({
        path: path.join(SCREENSHOT_DIR, "01-org-ce-ldap-settings.png"),
        fullPage: false
      });

      // 3. Clear session and navigate via native /login -> View SSO options -> LDAP (/login/ldap)
      await context.clearCookies();
      await page.goto(`${BASE_URL}/login`, { waitUntil: "networkidle" });
      const viewSsoBtn = page.getByRole("button", { name: /View SSO options/i });
      if (await viewSsoBtn.isVisible().catch(() => false)) {
        await viewSsoBtn.click();
      }
      await page.getByRole("button", { name: /Continue with LDAP/i }).click();
      await page.waitForURL(/\/login\/ldap/, { timeout: 15_000 });

      const orgSlugInput = page.locator('input[placeholder*="organization slug"]').first();
      await orgSlugInput.waitFor({ state: "visible", timeout: 10_000 });
      await orgSlugInput.fill(orgSlug);
      await page.locator('input[placeholder*="LDAP username"]').first().fill("ldap-dev");
      await page.locator('input[type="password"]').first().fill("SecretPass123!");

      await page.screenshot({
        path: path.join(SCREENSHOT_DIR, "02-login-ldap-form.png"),
        fullPage: false
      });

      // 4. Submit valid LDAP login -> dashboard
      await page.getByRole("button", { name: /Continue with LDAP/i }).click();
      await page.waitForURL(/\/(login\/select-organization|organizations\/)/, { timeout: 20_000 });
      if (page.url().includes("/login/select-organization")) {
        await page.getByText("CE Test Org").first().click();
        await page.waitForURL(/\/organizations\//, { timeout: 20_000 });
      }
      await expect(page.getByText("CE Test Org").first()).toBeVisible({ timeout: 20_000 });
      await page.screenshot({
        path: path.join(SCREENSHOT_DIR, "03-ldap-sso-logged-in.png"),
        fullPage: false
      });

      // 5. Re-login as admin and verify CE Group auto-sync in UI
      await context.clearCookies();
      await loginAsAdmin(page);
      const { orgToken: adminOrgToken } = await getOrgInfoAndToken(page);
      await page.goto(`${BASE_URL}/organizations/${orgId}/access-management?selectedTab=groups`, {
        waitUntil: "networkidle"
      });
      await expect(page.getByTestId("ce-groups-list").getByText(syncGroupName).first()).toBeVisible(
        {
          timeout: 20_000
        }
      );
      await page.getByTestId("ce-groups-list").getByText(syncGroupName).first().click();
      await expect(page.getByTestId("ce-group-members").getByText(allowedUserEmail)).toBeVisible({
        timeout: 15_000
      });
      await page.getByTestId("ce-group-members").scrollIntoViewIfNeeded();
      await page.screenshot({
        path: path.join(SCREENSHOT_DIR, "03b-ldap-synced-group-members.png"),
        fullPage: false
      });

      if (createdGroupId) {
        await page.request.delete(`${BASE_URL}/api/v4/ce/access-control/groups/${createdGroupId}`, {
          headers: { Authorization: `Bearer ${adminOrgToken}` }
        });
      }

      // 6. Invalid password rejection on /login/ldap
      await context.clearCookies();
      await page.goto(`${BASE_URL}/login/ldap`, { waitUntil: "networkidle" });
      await page.locator('input[placeholder*="organization slug"]').first().fill(orgSlug);
      await page.locator('input[placeholder*="LDAP username"]').first().fill("ldap-dev");
      await page.locator('input[type="password"]').first().fill("WrongPassword999!");
      await page.getByRole("button", { name: /Continue with LDAP/i }).click();

      const errorBanner = page.getByTestId("ce-ldap-error-banner");
      await expect(errorBanner).toBeVisible({ timeout: 15_000 });
      await expect(errorBanner).toContainText("Invalid LDAP credentials");
      await page.screenshot({
        path: path.join(SCREENSHOT_DIR, "04-ldap-invalid-password-rejected.png"),
        fullPage: false
      });

      // 7. Disallowed email domain rejection on /login/ldap
      await page.locator('input[placeholder*="LDAP username"]').first().fill("blocked-user");
      await page.locator('input[type="password"]').first().fill("BlockedPass123!");
      await page.getByRole("button", { name: /Continue with LDAP/i }).click();

      await expect(errorBanner).toBeVisible({ timeout: 15_000 });
      await expect(errorBanner).toContainText("not allowed by this organization's LDAP policy");
      await page.screenshot({
        path: path.join(SCREENSHOT_DIR, "05-ldap-disallowed-domain-rejected.png"),
        fullPage: false
      });

      // 8. Admin deletes CE LDAP configuration
      await loginAsAdmin(page);
      await page.goto(`${BASE_URL}/organizations/${orgId}/settings?selectedTab=sso-settings`, {
        waitUntil: "networkidle"
      });
      await ldapSection.waitFor({ state: "visible", timeout: 15_000 });
      await ldapSection.scrollIntoViewIfNeeded();
      await ldapSection.getByTestId("ce-ldap-delete-btn").click();
      await expect(ldapSection.getByTestId("ce-ldap-status-badge")).toHaveText("Not configured", {
        timeout: 15_000
      });
      await ldapSection.scrollIntoViewIfNeeded();
      await page.screenshot({
        path: path.join(SCREENSHOT_DIR, "06-org-ce-ldap-deleted.png"),
        fullPage: false
      });
    } finally {
      await mockLdap.close();
    }
  });
});
