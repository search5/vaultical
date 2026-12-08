import fs from "node:fs";
import path from "node:path";
import { expect, test } from "@playwright/test";

const BASE_URL = process.env.CE_E2E_BASE_URL || "http://localhost:8088";
const KEYCLOAK_HOST_URL = "http://localhost:8090";
const KEYCLOAK_CONTAINER_URL = "http://infisical-ce-keycloak:8080";
const OPENLDAP_CONTAINER_URL = "ldap://infisical-ce-openldap:1389";
const SCREENSHOT_DIR = path.resolve(__dirname, "../screenshots/real-idp");

const ADMIN_EMAIL = "ce-admin@infisical.local";
const ADMIN_PASSWORD = "CeStrongPassword123!";
const REALM = "infisical-ce";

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

  const selectOrgRes = await page.request.post(`${BASE_URL}/api/v3/auth/select-organization`, {
    headers: { Authorization: `Bearer ${userToken}` },
    data: { organizationId: org.id }
  });
  expect(selectOrgRes.ok()).toBeTruthy();
  const { token: orgToken } = (await selectOrgRes.json()) as { token: string };
  return { orgId: org.id, orgSlug: org.slug, orgToken };
};

const ensureCeGroup = async (
  page: import("@playwright/test").Page,
  orgToken: string,
  name: string,
  slug: string
) => {
  const headers = { Authorization: `Bearer ${orgToken}` };
  const listRes = await page.request.get(`${BASE_URL}/api/v4/ce/access-control/groups`, {
    headers
  });
  const listBody = (await listRes.json()) as { groups?: Array<{ id: string; slug: string }> };
  const existing = listBody.groups?.find((g) => g.slug === slug);
  if (existing) return existing.id;

  const createRes = await page.request.post(`${BASE_URL}/api/v4/ce/access-control/groups`, {
    headers,
    data: { name, slug }
  });
  expect(createRes.ok()).toBeTruthy();
  const body = (await createRes.json()) as { group: { id: string } };
  return body.group.id;
};

const provisionKeycloakRealm = async ({
  orgSlug,
  oidcEmail,
  samlIssuer
}: {
  orgSlug: string;
  oidcEmail: string;
  samlIssuer: string;
}) => {
  const tokenRes = await fetch(
    `${KEYCLOAK_HOST_URL}/realms/master/protocol/openid-connect/token`,
    {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: "admin-cli",
        username: "admin",
        password: "admin",
        grant_type: "password"
      })
    }
  );
  if (!tokenRes.ok) {
    throw new Error(`Keycloak admin token failed: ${tokenRes.status} ${await tokenRes.text()}`);
  }
  const { access_token: adminToken } = (await tokenRes.json()) as { access_token: string };
  const kcHeaders = {
    Authorization: `Bearer ${adminToken}`,
    "Content-Type": "application/json"
  };

  // Delete existing realm if present
  await fetch(`${KEYCLOAK_HOST_URL}/admin/realms/${REALM}`, {
    method: "DELETE",
    headers: kcHeaders
  });

  // Create fresh realm
  const createRealmRes = await fetch(`${KEYCLOAK_HOST_URL}/admin/realms`, {
    method: "POST",
    headers: kcHeaders,
    body: JSON.stringify({
      realm: REALM,
      enabled: true,
      sslRequired: "none"
    })
  });
  if (!createRealmRes.ok) {
    throw new Error(`Create realm failed: ${createRealmRes.status} ${await createRealmRes.text()}`);
  }

  // Create group keycloak-engineers
  const createGroupRes = await fetch(`${KEYCLOAK_HOST_URL}/admin/realms/${REALM}/groups`, {
    method: "POST",
    headers: kcHeaders,
    body: JSON.stringify({ name: "keycloak-engineers" })
  });
  if (!createGroupRes.ok) {
    throw new Error(`Create group failed: ${createGroupRes.status}`);
  }

  // Create user kc-dev in group keycloak-engineers
  const createUserRes = await fetch(`${KEYCLOAK_HOST_URL}/admin/realms/${REALM}/users`, {
    method: "POST",
    headers: kcHeaders,
    body: JSON.stringify({
      username: "kc-dev",
      email: oidcEmail,
      firstName: "Keycloak",
      lastName: "Developer",
      enabled: true,
      emailVerified: true,
      groups: ["/keycloak-engineers"],
      credentials: [
        {
          type: "password",
          value: "KeycloakPass123!",
          temporary: false
        }
      ]
    })
  });
  if (!createUserRes.ok) {
    throw new Error(`Create user failed: ${createUserRes.status} ${await createUserRes.text()}`);
  }

  // Create OIDC client with groups claim mapper
  const createOidcRes = await fetch(`${KEYCLOAK_HOST_URL}/admin/realms/${REALM}/clients`, {
    method: "POST",
    headers: kcHeaders,
    body: JSON.stringify({
      clientId: "infisical-ce-oidc",
      enabled: true,
      protocol: "openid-connect",
      publicClient: false,
      secret: "kc-oidc-secret-123",
      standardFlowEnabled: true,
      directAccessGrantsEnabled: true,
      redirectUris: [`${BASE_URL}/api/v1/ce/sso/oauth2/callback`],
      webOrigins: ["*"],
      protocolMappers: [
        {
          name: "groups-mapper",
          protocol: "openid-connect",
          protocolMapper: "oidc-group-membership-mapper",
          consentRequired: false,
          config: {
            "full.path": "false",
            "id.token.claim": "true",
            "access.token.claim": "true",
            "userinfo.token.claim": "true",
            "claim.name": "groups"
          }
        }
      ]
    })
  });
  if (!createOidcRes.ok) {
    throw new Error(`Create OIDC client failed: ${createOidcRes.status} ${await createOidcRes.text()}`);
  }

  // Create SAML 2.0 client with email, firstName, lastName, groups attribute mappers
  const acsUrl = `${BASE_URL}/api/v1/ce/sso/saml/acs/${orgSlug}`;
  const createSamlRes = await fetch(`${KEYCLOAK_HOST_URL}/admin/realms/${REALM}/clients`, {
    method: "POST",
    headers: kcHeaders,
    body: JSON.stringify({
      clientId: samlIssuer,
      enabled: true,
      protocol: "saml",
      frontchannelLogout: true,
      redirectUris: [acsUrl],
      attributes: {
        "saml.assertion.signature": "true",
        "saml.server.signature": "true",
        "saml.client.signature": "false",
        "saml.force.post.binding": "true",
        "saml_force_name_id_format": "true",
        "saml_name_id_format": "email",
        "saml_assertion_consumer_url_post": acsUrl,
        "saml.signature.algorithm": "RSA_SHA256"
      },
      protocolMappers: [
        {
          name: "email",
          protocol: "saml",
          protocolMapper: "saml-user-property-mapper",
          config: {
            "user.attribute": "email",
            "attribute.name": "email",
            "attribute.nameformat": "Basic"
          }
        },
        {
          name: "firstName",
          protocol: "saml",
          protocolMapper: "saml-user-property-mapper",
          config: {
            "user.attribute": "firstName",
            "attribute.name": "firstName",
            "attribute.nameformat": "Basic"
          }
        },
        {
          name: "lastName",
          protocol: "saml",
          protocolMapper: "saml-user-property-mapper",
          config: {
            "user.attribute": "lastName",
            "attribute.name": "lastName",
            "attribute.nameformat": "Basic"
          }
        },
        {
          name: "groups",
          protocol: "saml",
          protocolMapper: "saml-group-membership-mapper",
          config: {
            "attribute.name": "groups",
            "attribute.nameformat": "Basic",
            "full.path": "false",
            "single": "false"
          }
        }
      ]
    })
  });
  if (!createSamlRes.ok) {
    throw new Error(`Create SAML client failed: ${createSamlRes.status} ${await createSamlRes.text()}`);
  }

  // Fetch SAML IdP descriptor XML to extract real X.509 signing certificate
  const descriptorRes = await fetch(
    `${KEYCLOAK_HOST_URL}/realms/${REALM}/protocol/saml/descriptor`
  );
  if (!descriptorRes.ok) {
    throw new Error(`Fetch SAML descriptor failed: ${descriptorRes.status}`);
  }
  const descriptorXml = await descriptorRes.text();
  const certMatch = descriptorXml.match(/<ds:X509Certificate>([^<]+)<\/ds:X509Certificate>/);
  if (!certMatch) {
    throw new Error("Could not extract X509Certificate from Keycloak SAML descriptor");
  }
  const rawCert = certMatch[1].replace(/\s+/g, "");
  const wrappedLines = rawCert.match(/.{1,64}/g)?.join("\n") ?? rawCert;
  const certPem = `-----BEGIN CERTIFICATE-----\n${wrappedLines}\n-----END CERTIFICATE-----`;

  return {
    discoveryUrl: `${KEYCLOAK_CONTAINER_URL}/realms/${REALM}/.well-known/openid-configuration`,
    samlEntryPoint: `${KEYCLOAK_HOST_URL}/realms/${REALM}/protocol/saml`,
    samlIdpIssuer: `${KEYCLOAK_HOST_URL}/realms/${REALM}`,
    samlCertPem: certPem
  };
};

test.describe("Real Keycloak (OIDC + SAML) & Real OpenLDAP Integration E2E", () => {
  test("verifies live Keycloak OIDC, live Keycloak SAML 2.0, and live OpenLDAP end-to-end", async ({
    page,
    browser
  }) => {
    fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
    const kcUserEmail = "kc-dev@kc-corp.example";

    // 1. Admin login & org info
    await loginAsAdmin(page);
    const { orgId, orgSlug, orgToken } = await getOrgInfoAndToken(page);
    const samlSpIssuer = `${BASE_URL}/api/v1/ce/sso/saml/metadata/${orgSlug}`;

    // Provision real Keycloak realm & ensure CE groups exist
    const kc = await provisionKeycloakRealm({
      orgSlug,
      oidcEmail: kcUserEmail,
      samlIssuer: samlSpIssuer
    });
    const kcGroupId = await ensureCeGroup(page, orgToken, "keycloak-engineers", "keycloak-engineers");
    const ldapGroupId = await ensureCeGroup(
      page,
      orgToken,
      "openldap-engineers",
      "openldap-engineers"
    );

    // =========================================================================
    // PART A: REAL KEYCLOAK OIDC (Discovery + RS256 JWKS + Group Sync)
    // =========================================================================
    await page.goto(`${BASE_URL}/organizations/${orgId}/settings?selectedTab=sso-settings`, {
      waitUntil: "networkidle"
    });
    const oauthSection = page.getByTestId("ce-oauth2-sso-section");
    await oauthSection.waitFor({ state: "visible", timeout: 20_000 });
    await oauthSection.scrollIntoViewIfNeeded();

    await oauthSection.locator("#ce-oauth2-display-name").fill("Keycloak OIDC");
    await oauthSection.locator("#ce-oauth2-discovery-url").fill(kc.discoveryUrl);
    await oauthSection.locator("#ce-oauth2-client-id").fill("infisical-ce-oidc");
    await oauthSection.locator("#ce-oauth2-client-secret").fill("kc-oidc-secret-123");
    await oauthSection.locator("#ce-oauth2-allowed-domains").fill("kc-corp.example");
    if (!(await oauthSection.locator("#ce-oauth2-active").isChecked())) {
      await oauthSection.locator("#ce-oauth2-active").check();
    }
    if (!(await oauthSection.locator("#ce-oauth2-sync-groups").isChecked())) {
      await oauthSection.locator("#ce-oauth2-sync-groups").check();
    }

    await oauthSection.getByRole("button", { name: /Test Discovery/i }).click();
    await expect(oauthSection.getByTestId("ce-oauth2-discovery-preview")).toBeVisible({
      timeout: 15_000
    });
    await oauthSection.getByRole("button", { name: /Save/i }).click();
    await expect(oauthSection.getByText(/Active \(OIDC\)/i).first()).toBeVisible({
      timeout: 15_000
    });

    // Fresh context -> Native /login -> View SSO options -> OIDC -> Real Keycloak Login
    const oidcCtx = await browser.newContext();
    const oidcPage = await oidcCtx.newPage();
    await oidcPage.goto(`${BASE_URL}/login`, { waitUntil: "networkidle" });
    const viewSsoOidc = oidcPage.getByRole("button", { name: /View SSO options/i });
    if (await viewSsoOidc.isVisible().catch(() => false)) await viewSsoOidc.click();
    await oidcPage.getByRole("button", { name: /Continue with OIDC/i }).click();
    await oidcPage.waitForURL(/\/login\/oidc/, { timeout: 15_000 });
    await expect(oidcPage.getByText(/OIDC Login|Log in with OIDC/i).first()).toBeVisible({
      timeout: 15_000
    });
    await oidcPage.locator('input[type="email"], input[type="text"]').first().fill(kcUserEmail);
    await oidcPage.getByRole("button", { name: /Continue with OIDC/i }).click();

    // Real Keycloak login page
    await oidcPage.waitForURL(/localhost:8090\/realms\/infisical-ce/, { timeout: 20_000 });
    await oidcPage.locator("#username").fill("kc-dev");
    await oidcPage.locator("#password").fill("KeycloakPass123!");
    await oidcPage.screenshot({
      path: path.join(SCREENSHOT_DIR, "01-keycloak-oidc-login-page.png"),
      fullPage: false
    });
    await oidcPage.locator("#kc-login").click();

    await oidcPage.waitForURL(/localhost:8088\/(login\/select-organization|organizations\/)/, {
      timeout: 25_000
    });
    if (oidcPage.url().includes("/login/select-organization")) {
      await oidcPage.getByText("CE Test Org").first().click();
      await oidcPage.waitForURL(/\/organizations\//, { timeout: 20_000 });
    }
    await expect(oidcPage.getByText("CE Test Org").first()).toBeVisible({ timeout: 20_000 });
    await oidcPage.screenshot({
      path: path.join(SCREENSHOT_DIR, "02-keycloak-oidc-logged-in.png"),
      fullPage: false
    });
    await oidcCtx.close();

    // Verify keycloak-engineers CE group membership synced via real Keycloak OIDC
    const kcMembersRes = await page.request.get(
      `${BASE_URL}/api/v4/ce/access-control/groups/${kcGroupId}/members`,
      { headers: { Authorization: `Bearer ${orgToken}` } }
    );
    expect(kcMembersRes.ok()).toBeTruthy();
    const kcMembersBody = (await kcMembersRes.json()) as {
      users?: Array<{ email: string }>;
      members?: Array<{ email: string }>;
    };
    const kcMemberEmails = (kcMembersBody.users ?? kcMembersBody.members ?? []).map((m) => m.email);
    expect(kcMemberEmails).toContain(kcUserEmail);

    // =========================================================================
    // PART B: REAL KEYCLOAK SAML 2.0 (AuthnRequest + RS256 XML-DSig ACS)
    // =========================================================================
    await page.goto(`${BASE_URL}/organizations/${orgId}/settings?selectedTab=sso-settings`, {
      waitUntil: "networkidle"
    });
    const samlSection = page.getByTestId("ce-saml-sso-section");
    await samlSection.waitFor({ state: "visible", timeout: 20_000 });
    await samlSection.scrollIntoViewIfNeeded();

    await samlSection.locator("#ce-saml-display-name").fill("Keycloak SAML 2.0");
    await samlSection.locator("#ce-saml-entry-point").fill(kc.samlEntryPoint);
    await samlSection.locator("#ce-saml-idp-issuer").fill(kc.samlIdpIssuer);
    await samlSection.locator("#ce-saml-idp-cert").fill(kc.samlCertPem);
    await samlSection.locator("#ce-saml-allowed-domains").fill("kc-corp.example");
    if (!(await samlSection.locator("#ce-saml-active").isChecked())) {
      await samlSection.locator("#ce-saml-active").check();
    }
    if (!(await samlSection.locator("#ce-saml-sync-groups").isChecked())) {
      await samlSection.locator("#ce-saml-sync-groups").check();
    }

    await samlSection.getByRole("button", { name: /Save/i }).click();
    await expect(samlSection.getByText(/Active \(SAML 2\.0\)/i).first()).toBeVisible({
      timeout: 15_000
    });

    // Fresh context -> Native /login -> View SSO options -> SAML -> Real Keycloak SAML Login
    const samlCtx = await browser.newContext();
    const samlPage = await samlCtx.newPage();
    await samlPage.goto(`${BASE_URL}/login`, { waitUntil: "networkidle" });
    const viewSsoSaml = samlPage.getByRole("button", { name: /View SSO options/i });
    if (await viewSsoSaml.isVisible().catch(() => false)) await viewSsoSaml.click();
    await samlPage.getByRole("button", { name: /Continue with SAML/i }).click();
    await samlPage.waitForURL(/\/login\/saml/, { timeout: 15_000 });
    await expect(samlPage.getByText(/SAML Login|Log in with SAML/i).first()).toBeVisible({
      timeout: 15_000
    });
    await samlPage.locator('input[type="email"], input[type="text"]').first().fill(kcUserEmail);
    await samlPage.getByRole("button", { name: /Continue with SAML/i }).click();

    // Real Keycloak SAML login page
    await samlPage.waitForURL(/localhost:8090\/realms\/infisical-ce/, { timeout: 20_000 });
    await samlPage.locator("#username").fill("kc-dev");
    await samlPage.locator("#password").fill("KeycloakPass123!");
    await samlPage.screenshot({
      path: path.join(SCREENSHOT_DIR, "03-keycloak-saml-login-page.png"),
      fullPage: false
    });
    await samlPage.locator("#kc-login").click();

    await samlPage.waitForURL(/localhost:8088\/(login\/select-organization|organizations\/)/, {
      timeout: 25_000
    });
    if (samlPage.url().includes("/login/select-organization")) {
      await samlPage.getByText("CE Test Org").first().click();
      await samlPage.waitForURL(/\/organizations\//, { timeout: 20_000 });
    }
    await expect(samlPage.getByText("CE Test Org").first()).toBeVisible({ timeout: 20_000 });
    await samlPage.screenshot({
      path: path.join(SCREENSHOT_DIR, "04-keycloak-saml-logged-in.png"),
      fullPage: false
    });
    await samlCtx.close();

    // =========================================================================
    // PART C: REAL OPENLDAP 2.6 (Test Connection + Bind Auth + Group Sync)
    // =========================================================================
    await page.goto(`${BASE_URL}/organizations/${orgId}/settings?selectedTab=sso-settings`, {
      waitUntil: "networkidle"
    });
    const ldapSection = page.getByTestId("ce-ldap-sso-section");
    await ldapSection.waitFor({ state: "visible", timeout: 20_000 });
    await ldapSection.scrollIntoViewIfNeeded();

    if (!(await ldapSection.locator("#ce-ldap-active").isChecked())) {
      await ldapSection.locator("#ce-ldap-active").check();
    }
    if (!(await ldapSection.locator("#ce-ldap-manage-groups").isChecked())) {
      await ldapSection.locator("#ce-ldap-manage-groups").check();
    }
    await ldapSection.getByTestId("ce-ldap-url-input").fill(OPENLDAP_CONTAINER_URL);
    await ldapSection.getByTestId("ce-ldap-bind-dn-input").fill("cn=admin,dc=example,dc=org");
    await ldapSection.getByTestId("ce-ldap-bind-pass-input").fill("OpenLdapAdminPass123!");
    await ldapSection.getByTestId("ce-ldap-search-base-input").fill("ou=users,dc=example,dc=org");
    await ldapSection.getByTestId("ce-ldap-allowed-domains-input").fill("openldap-corp.example");
    await ldapSection.getByTestId("ce-ldap-group-base-input").fill("ou=groups,dc=example,dc=org");

    await ldapSection.getByTestId("ce-ldap-test-btn").click();
    await expect(ldapSection.getByTestId("ce-ldap-test-result")).toContainText(
      "Connection Test Passed",
      { timeout: 15_000 }
    );
    await ldapSection.getByTestId("ce-ldap-save-btn").click();
    await expect(ldapSection.getByTestId("ce-ldap-status-badge")).toHaveText("Active", {
      timeout: 15_000
    });
    await ldapSection.scrollIntoViewIfNeeded();
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "05-openldap-settings-test-passed.png"),
      fullPage: false
    });

    // Fresh context -> Direct URL /login/ldap?organizationSlug=... -> Real OpenLDAP Login
    const ldapCtx = await browser.newContext();
    const ldapPage = await ldapCtx.newPage();
    await ldapPage.goto(`${BASE_URL}/login/ldap?organizationSlug=${encodeURIComponent(orgSlug)}`, {
      waitUntil: "networkidle"
    });
    await ldapPage.locator('input[placeholder*="LDAP username"]').first().fill("openldap-dev");
    await ldapPage.locator('input[type="password"]').first().fill("OpenLdapUserPass123!");
    await ldapPage.getByRole("button", { name: /Continue with LDAP/i }).click();

    await ldapPage.waitForURL(/localhost:8088\/(login\/select-organization|organizations\/)/, {
      timeout: 20_000
    });
    if (ldapPage.url().includes("/login/select-organization")) {
      await ldapPage.getByText("CE Test Org").first().click();
      await ldapPage.waitForURL(/\/organizations\//, { timeout: 20_000 });
    }
    await expect(ldapPage.getByText("CE Test Org").first()).toBeVisible({ timeout: 20_000 });
    await ldapPage.screenshot({
      path: path.join(SCREENSHOT_DIR, "06-openldap-logged-in.png"),
      fullPage: false
    });
    await ldapCtx.close();

    // Verify openldap-engineers CE group membership synced via real OpenLDAP
    const ldapMembersRes = await page.request.get(
      `${BASE_URL}/api/v4/ce/access-control/groups/${ldapGroupId}/members`,
      { headers: { Authorization: `Bearer ${orgToken}` } }
    );
    expect(ldapMembersRes.ok()).toBeTruthy();
    const ldapMembersBody = (await ldapMembersRes.json()) as {
      users?: Array<{ email: string }>;
      members?: Array<{ email: string }>;
    };
    const ldapMemberEmails = (ldapMembersBody.users ?? ldapMembersBody.members ?? []).map(
      (m) => m.email
    );
    expect(ldapMemberEmails).toContain("openldap-dev@openldap-corp.example");

    // Verify disallowed domain rejection against real OpenLDAP
    const blockedCtx = await browser.newContext();
    const blockedPage = await blockedCtx.newPage();
    await blockedPage.goto(
      `${BASE_URL}/login/ldap?organizationSlug=${encodeURIComponent(orgSlug)}`,
      { waitUntil: "networkidle" }
    );
    await blockedPage.locator('input[placeholder*="LDAP username"]').first().fill("openldap-blocked");
    await blockedPage.locator('input[type="password"]').first().fill("BlockedUserPass123!");
    await blockedPage.getByRole("button", { name: /Continue with LDAP/i }).click();
    await expect(blockedPage.getByTestId("ce-ldap-error-banner")).toContainText(
      "not allowed by this organization's LDAP policy",
      { timeout: 15_000 }
    );
    await blockedCtx.close();

    // Clean up temporary SSO configs
    await page.request.delete(`${BASE_URL}/api/v1/ce/sso/oauth2/config`, {
      headers: { Authorization: `Bearer ${orgToken}` }
    });
    await page.request.delete(`${BASE_URL}/api/v1/ce/sso/saml/config`, {
      headers: { Authorization: `Bearer ${orgToken}` }
    });
    await page.request.delete(`${BASE_URL}/api/v1/ce/sso/ldap/config`, {
      headers: { Authorization: `Bearer ${orgToken}` }
    });
  });
});
