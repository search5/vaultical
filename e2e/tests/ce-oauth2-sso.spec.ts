import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { expect, test } from "@playwright/test";

const BASE_URL = process.env.CE_E2E_BASE_URL || "http://localhost:8088";
const SCREENSHOT_DIR = path.resolve(__dirname, "../screenshots/oauth2-sso");

type TMockIdpState = {
  email: string;
  name: string;
  groups: string[];
};

const base64url = (input: Buffer | string) =>
  Buffer.from(input)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");

const startMockOidcOAuth2Idp = async () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const publicJwk = publicKey.export({ format: "jwk" }) as Record<string, unknown>;
  publicJwk.kid = "ce-mock-key-1";
  publicJwk.alg = "RS256";
  publicJwk.use = "sig";

  const state: TMockIdpState = {
    email: "sso-user@corp.example.com",
    name: "SSO Alice",
    groups: []
  };

  const issuedCodes = new Map<
    string,
    { nonce?: string; codeChallenge?: string; clientId: string }
  >();

  let port = 0;

  const signIdToken = ({
    issuer,
    clientId,
    nonce
  }: {
    issuer: string;
    clientId: string;
    nonce?: string;
  }) => {
    const now = Math.floor(Date.now() / 1000);
    const header = base64url(JSON.stringify({ alg: "RS256", typ: "JWT", kid: "ce-mock-key-1" }));
    const payload = base64url(
      JSON.stringify({
        iss: issuer,
        sub: `sub-${state.email}`,
        aud: clientId,
        iat: now,
        exp: now + 300,
        email: state.email,
        name: state.name,
        groups: state.groups,
        ...(nonce ? { nonce } : {})
      })
    );
    const signingInput = `${header}.${payload}`;
    const signature = crypto
      .createSign("RSA-SHA256")
      .update(signingInput)
      .sign(privateKey);
    return `${signingInput}.${base64url(signature)}`;
  };

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url ?? "/", `http://127.0.0.1:${port}`);
    const backendOrigin = `http://host.containers.internal:${port}`;
    const browserOrigin = `http://127.0.0.1:${port}`;

    if (reqUrl.pathname === "/.well-known/openid-configuration") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          issuer: backendOrigin,
          authorization_endpoint: `${browserOrigin}/authorize`,
          token_endpoint: `${backendOrigin}/token`,
          userinfo_endpoint: `${backendOrigin}/userinfo`,
          jwks_uri: `${backendOrigin}/.well-known/jwks.json`
        })
      );
      return;
    }

    if (reqUrl.pathname === "/.well-known/jwks.json") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ keys: [publicJwk] }));
      return;
    }

    if (reqUrl.pathname === "/authorize") {
      const redirectUri = reqUrl.searchParams.get("redirect_uri") ?? "";
      const oauthState = reqUrl.searchParams.get("state") ?? "";
      const nonce = reqUrl.searchParams.get("nonce") ?? undefined;
      const clientId = reqUrl.searchParams.get("client_id") ?? "ce-mock-client";
      const codeChallenge = reqUrl.searchParams.get("code_challenge") ?? undefined;
      const code = crypto.randomBytes(16).toString("hex");
      issuedCodes.set(code, { nonce, codeChallenge, clientId });

      const callback = new URL(redirectUri);
      callback.searchParams.set("code", code);
      callback.searchParams.set("state", oauthState);
      res.writeHead(302, { Location: callback.toString() });
      res.end();
      return;
    }

    if (reqUrl.pathname === "/token" && req.method === "POST") {
      let body = "";
      req.on("data", (chunk) => {
        body += String(chunk);
      });
      req.on("end", () => {
        const params = new URLSearchParams(body);
        const code = params.get("code") ?? "";
        const codeVerifier = params.get("code_verifier") ?? "";
        const record = issuedCodes.get(code);
        if (!record) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "invalid_grant" }));
          return;
        }
        issuedCodes.delete(code);

        if (record.codeChallenge) {
          const computed = base64url(crypto.createHash("sha256").update(codeVerifier).digest());
          if (computed !== record.codeChallenge) {
            res.writeHead(400, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "invalid_pkce" }));
            return;
          }
        }

        const idToken = signIdToken({
          issuer: backendOrigin,
          clientId: record.clientId,
          nonce: record.nonce
        });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            access_token: `mock-access-${code}`,
            token_type: "Bearer",
            id_token: idToken
          })
        );
      });
      return;
    }

    if (reqUrl.pathname === "/userinfo") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          sub: `sub-${state.email}`,
          email: state.email,
          name: state.name,
          groups: state.groups
        })
      );
      return;
    }

    res.writeHead(404);
    res.end("Not Found");
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "0.0.0.0", () => {
      const addr = server.address();
      if (addr && typeof addr === "object") {
        port = addr.port;
      }
      resolve();
    });
  });

  return {
    port,
    state,
    discoveryUrl: `http://host.containers.internal:${port}/.well-known/openid-configuration`,
    browserAuthEndpoint: `http://127.0.0.1:${port}/authorize`,
    backendTokenEndpoint: `http://host.containers.internal:${port}/token`,
    backendUserinfoEndpoint: `http://host.containers.internal:${port}/userinfo`,
    close: () => new Promise<void>((resolve) => server.close(() => resolve()))
  };
};

test.describe("CE OAuth 2.0 / OIDC SSO E2E", () => {
  test.beforeAll(() => {
    fs.rmSync(SCREENSHOT_DIR, { recursive: true, force: true });
    fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
  });

  test("verifies OIDC Discovery + RS256 login, pure OAuth 2.0 UserInfo login, and domain restriction", async ({
    page,
    browser
  }) => {
    const idp = await startMockOidcOAuth2Idp();
    const suffix = Date.now().toString().slice(-6);

    try {
      // 1. Admin login
      await page.goto(`${BASE_URL}/login`, { waitUntil: "domcontentloaded" });
      await page.waitForSelector('input[type="email"], input[name="email"], input[type="password"]', {
        timeout: 30_000
      });

      if (page.url().includes("/login")) {
        await page
          .locator('input[type="email"], input[name="email"], input[type="text"]')
          .first()
          .fill("ce-admin@infisical.local");
        const pwInput = page.locator('input[type="password"]').first();
        if (await pwInput.isVisible().catch(() => false)) {
          await pwInput.fill("CeStrongPassword123!");
          await page.locator('button[type="submit"]').first().click();
        } else {
          await page.locator('button[type="submit"]').first().click();
          await pwInput.waitFor({ timeout: 15_000 });
          await pwInput.fill("CeStrongPassword123!");
          await page.locator('button[type="submit"]').first().click();
        }
        await page.waitForURL((url) => !url.pathname.includes("/login"), { timeout: 30_000 });
      }

      const tokenRes = await page.request.post(`${BASE_URL}/api/v1/auth/token`);
      expect(tokenRes.ok()).toBeTruthy();
      const { token: userToken } = (await tokenRes.json()) as { token: string };

      const orgsRes = await page.request.get(`${BASE_URL}/api/v1/organization`, {
        headers: { Authorization: `Bearer ${userToken}` }
      });
      const { organizations } = (await orgsRes.json()) as {
        organizations: Array<{ id: string; slug: string }>;
      };
      const org = organizations[0];

      const selectOrgRes = await page.request.post(`${BASE_URL}/api/v3/auth/select-organization`, {
        headers: { Authorization: `Bearer ${userToken}` },
        data: { organizationId: org.id }
      });
      const { token: orgToken } = (await selectOrgRes.json()) as { token: string };
      const authHeaders = { Authorization: `Bearer ${orgToken}` };

      // 2. Configure CE OIDC SSO in Organization Settings -> SSO tab
      await page.goto(`${BASE_URL}/organizations/${org.id}/settings?selectedTab=sso-settings`);
      const ssoSection = page.getByTestId("ce-oauth2-sso-section");
      await expect(ssoSection).toBeVisible({ timeout: 25_000 });

      await page.locator("#ce-oauth2-protocol").selectOption("oidc");
      await page.locator("#ce-oauth2-config-type").selectOption("discovery");
      await page.locator("#ce-oauth2-display-name").fill("CE Mock OIDC");
      await page.locator("#ce-oauth2-discovery-url").fill(idp.discoveryUrl);
      await ssoSection.getByRole("button", { name: "Test Discovery" }).click();
      await expect(page.getByTestId("ce-oauth2-discovery-preview")).toBeVisible({
        timeout: 10_000
      });

      await page.locator("#ce-oauth2-client-id").fill("ce-mock-client");
      await page.locator("#ce-oauth2-client-secret").fill("ce-mock-secret");
      await page.locator("#ce-oauth2-allowed-domains").fill("corp.example.com");
      if (!(await page.locator("#ce-oauth2-active").isChecked())) {
        await page.locator("#ce-oauth2-active").check();
      }
      if (!(await page.locator("#ce-oauth2-sync-groups").isChecked())) {
        await page.locator("#ce-oauth2-sync-groups").check();
      }
      await ssoSection.getByRole("button", { name: "Save CE OAuth2 / OIDC Config" }).click();
      await expect(ssoSection.getByText("Active (OIDC)")).toBeVisible({ timeout: 10_000 });

      // Create a CE group to verify automatic group sync during OIDC login
      const syncGroupSlug = `sso-sync-${suffix}`;
      const createGroupRes = await page.request.post(`${BASE_URL}/api/v4/ce/access-control/groups`, {
        headers: authHeaders,
        data: { name: `SSO Sync ${suffix}`, slug: syncGroupSlug }
      });
      expect(createGroupRes.ok()).toBeTruthy();
      const { group: syncGroup } = (await createGroupRes.json()) as { group: { id: string } };

      await page.screenshot({
        path: path.join(SCREENSHOT_DIR, "01a-org-ce-oidc-discovery-settings.png"),
        fullPage: true
      });

      // 3. Fresh browser context -> Login page -> CE OIDC SSO login -> Dashboard
      idp.state.email = `oidc-user-${suffix}@corp.example.com`;
      idp.state.name = "OIDC Tester";
      idp.state.groups = [syncGroupSlug];

      const oidcContext = await browser.newContext();
      const oidcPage = await oidcContext.newPage();
      await oidcPage.goto(`${BASE_URL}/login`, { waitUntil: "domcontentloaded" });
      await oidcPage.getByText("View SSO options").click();
      await expect(oidcPage.getByRole("button", { name: "OIDC" })).toBeVisible({ timeout: 15_000 });
      await oidcPage.screenshot({
        path: path.join(SCREENSHOT_DIR, "02a-login-view-sso-options.png"),
        fullPage: true
      });
      await oidcPage.getByRole("button", { name: "OIDC" }).click();
      await oidcPage.waitForURL((url) => url.pathname.includes("/login/oidc"), { timeout: 15_000 });
      await oidcPage.locator("#oidc-work-email").fill(idp.state.email);
      await oidcPage.screenshot({
        path: path.join(SCREENSHOT_DIR, "02b-login-oidc-work-email.png"),
        fullPage: true
      });
      await oidcPage.getByRole("button", { name: "Continue with OIDC" }).click();

      await oidcPage.waitForURL(
        (url) =>
          url.pathname.includes("/organizations/") ||
          url.pathname.includes("/login/select-organization"),
        { timeout: 30_000 }
      );
      await expect(oidcPage.getByText("CE Test Org").first()).toBeVisible({ timeout: 25_000 });
      const oidcTokenRes = await oidcPage.request.post(`${BASE_URL}/api/v1/auth/token`);
      expect(oidcTokenRes.ok()).toBeTruthy();
      await oidcPage.screenshot({
        path: path.join(SCREENSHOT_DIR, "03a-oidc-sso-logged-in-dashboard.png"),
        fullPage: true
      });
      await oidcContext.close();

      // Verify OIDC user was automatically synced into the matching CE group (API + UI screenshot)
      const membersRes = await page.request.get(
        `${BASE_URL}/api/v4/ce/access-control/groups/${syncGroup.id}/members`,
        { headers: authHeaders }
      );
      expect(membersRes.ok()).toBeTruthy();
      const { users: syncedUsers } = (await membersRes.json()) as {
        users: Array<{ email?: string | null }>;
      };
      expect(syncedUsers.some((u) => u.email === idp.state.email)).toBe(true);

      await page.goto(`${BASE_URL}/organizations/${org.id}/access-management?selectedTab=groups`);
      await expect(page.getByTestId("ce-groups-list").getByText(syncGroupSlug)).toBeVisible({
        timeout: 20_000
      });
      await page.getByTestId("ce-groups-list").getByText(syncGroupSlug).click();
      await expect(page.getByTestId("ce-group-members").getByText(idp.state.email)).toBeVisible({
        timeout: 10_000
      });
      await page.getByTestId("ce-group-members").scrollIntoViewIfNeeded();
      await page.screenshot({
        path: path.join(SCREENSHOT_DIR, "03b-oidc-synced-group-members.png")
      });

      await page.request.delete(`${BASE_URL}/api/v4/ce/access-control/groups/${syncGroup.id}`, {
        headers: authHeaders
      });

      // 4. Switch to Pure OAuth 2.0 (UserInfo) via v4 public CE API, screenshot settings UI, and test login
      const switchRes = await page.request.put(`${BASE_URL}/api/v4/ce/sso/oauth2/config`, {
        headers: authHeaders,
        data: {
          protocolMode: "oauth2",
          configurationType: "custom",
          isActive: true,
          displayName: "CE Pure OAuth2",
          authorizationEndpoint: idp.browserAuthEndpoint,
          tokenEndpoint: idp.backendTokenEndpoint,
          userinfoEndpoint: idp.backendUserinfoEndpoint,
          clientId: "ce-mock-oauth2-client",
          clientSecret: "ce-mock-oauth2-secret",
          scopes: "email profile",
          emailClaim: "email",
          nameClaim: "name",
          groupsClaim: "groups",
          allowedEmailDomains: "corp.example.com",
          manageGroupMemberships: false,
          usePkce: true
        }
      });
      expect(switchRes.ok()).toBeTruthy();

      await page.goto(`${BASE_URL}/organizations/${org.id}/settings?selectedTab=sso-settings`);
      await expect(page.getByTestId("ce-oauth2-sso-section").getByText("Active (OAUTH2)")).toBeVisible({
        timeout: 20_000
      });
      await page.getByTestId("ce-oauth2-sso-section").scrollIntoViewIfNeeded();
      await page.screenshot({
        path: path.join(SCREENSHOT_DIR, "01b-org-ce-oauth2-pure-settings.png")
      });

      idp.state.email = `oauth2-user-${suffix}@corp.example.com`;
      idp.state.name = "OAuth2 Tester";
      const oauth2Context = await browser.newContext();
      const oauth2Page = await oauth2Context.newPage();
      await oauth2Page.goto(`${BASE_URL}/api/v1/ce/sso/oauth2/login/${org.slug}`, {
        waitUntil: "domcontentloaded"
      });
      await oauth2Page.waitForURL(
        (url) =>
          url.pathname.includes("/organizations/") ||
          url.pathname.includes("/login/select-organization"),
        { timeout: 30_000 }
      );
      await expect(oauth2Page.getByText("CE Test Org").first()).toBeVisible({ timeout: 25_000 });
      const oauth2TokenRes = await oauth2Page.request.post(`${BASE_URL}/api/v1/auth/token`);
      expect(oauth2TokenRes.ok()).toBeTruthy();
      await oauth2Page.screenshot({
        path: path.join(SCREENSHOT_DIR, "04-oauth2-pure-logged-in-dashboard.png"),
        fullPage: true
      });
      await oauth2Context.close();

      // 5. Disallowed email domain redirects browser to /login with error banner + screenshot
      idp.state.email = `blocked-${suffix}@untrusted.org`;
      const blockedContext = await browser.newContext();
      const blockedPage = await blockedContext.newPage();
      await blockedPage.goto(`${BASE_URL}/api/v1/ce/sso/oauth2/login/${org.slug}`, {
        waitUntil: "domcontentloaded"
      });
      await blockedPage.waitForURL((url) => url.pathname.includes("/login"), { timeout: 15_000 });
      const errBanner = blockedPage.getByTestId("ce-sso-error-banner");
      await expect(errBanner).toBeVisible({ timeout: 15_000 });
      await expect(errBanner).toContainText("not allowed");
      await blockedPage.screenshot({
        path: path.join(SCREENSHOT_DIR, "05-disallowed-domain-rejected.png"),
        fullPage: true
      });
      await blockedContext.close();

      // 6. Clean up config via v4 API
      const delRes = await page.request.delete(`${BASE_URL}/api/v4/ce/sso/oauth2/config`, {
        headers: authHeaders
      });
      expect(delRes.ok()).toBeTruthy();
    } finally {
      await idp.close();
    }
  });
});
