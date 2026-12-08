import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { expect, test } from "@playwright/test";

const backendRequire = createRequire(path.resolve(__dirname, "../../backend/package.json"));
const { SignedXml } = backendRequire("xml-crypto") as {
  SignedXml: new (opts: {
    privateKey: string;
    publicCert: string;
    signatureAlgorithm: string;
    canonicalizationAlgorithm: string;
  }) => {
    addReference: (opts: {
      xpath: string;
      digestAlgorithm: string;
      transforms: string[];
    }) => void;
    computeSignature: (
      xml: string,
      opts?: { location?: { reference: string; action: string } }
    ) => void;
    getSignedXml: () => string;
  };
};

const BASE_URL = process.env.CE_E2E_BASE_URL || "http://localhost:8088";
const SCREENSHOT_DIR = path.resolve(__dirname, "../screenshots/saml-sso");

const generateKeyAndCert = () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ce-saml-e2e-"));
  const keyPath = path.join(tmpDir, "idp.key");
  const certPath = path.join(tmpDir, "idp.crt");
  try {
    execFileSync(
      "openssl",
      [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        keyPath,
        "-out",
        certPath,
        "-days",
        "1",
        "-nodes",
        "-subj",
        "/CN=ce-mock-saml-idp.local"
      ],
      { stdio: "ignore" }
    );
    return {
      privateKey: fs.readFileSync(keyPath, "utf8"),
      certPem: fs.readFileSync(certPath, "utf8")
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
};

const buildSignedSamlResponseBase64 = ({
  privateKey,
  certPem,
  issuer,
  audience,
  acsUrl,
  inResponseTo,
  email,
  groups
}: {
  privateKey: string;
  certPem: string;
  issuer: string;
  audience: string;
  acsUrl: string;
  inResponseTo?: string;
  email: string;
  groups?: string[];
}) => {
  const now = new Date();
  const notBefore = new Date(now.getTime() - 60_000).toISOString();
  const notOnOrAfter = new Date(now.getTime() + 300_000).toISOString();
  const responseId = `_resp_${crypto.randomBytes(8).toString("hex")}`;
  const assertionId = `_assert_${crypto.randomBytes(8).toString("hex")}`;
  const inRespAttr = inResponseTo ? ` InResponseTo="${inResponseTo}"` : "";
  const groupValues = (groups ?? [])
    .map((g) => `<saml:AttributeValue>${g}</saml:AttributeValue>`)
    .join("");
  const groupsAttrXml = groups?.length
    ? `<saml:Attribute Name="groups">${groupValues}</saml:Attribute>`
    : "";

  const assertionXml = `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${assertionId}" IssueInstant="${now.toISOString()}" Version="2.0"><saml:Issuer>${issuer}</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${email}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData${inRespAttr} NotOnOrAfter="${notOnOrAfter}" Recipient="${acsUrl}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="${notBefore}" NotOnOrAfter="${notOnOrAfter}"><saml:AudienceRestriction><saml:Audience>${audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="${now.toISOString()}" SessionIndex="${assertionId}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>${email}</saml:AttributeValue></saml:Attribute><saml:Attribute Name="firstName"><saml:AttributeValue>SAML</saml:AttributeValue></saml:Attribute><saml:Attribute Name="lastName"><saml:AttributeValue>Tester</saml:AttributeValue></saml:Attribute>${groupsAttrXml}</saml:AttributeStatement></saml:Assertion>`;

  const signer = new SignedXml({
    privateKey,
    publicCert: certPem,
    signatureAlgorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    canonicalizationAlgorithm: "http://www.w3.org/2001/10/xml-exc-c14n#"
  });
  signer.addReference({
    xpath: `//*[local-name(.)='Assertion' and @ID='${assertionId}']`,
    digestAlgorithm: "http://www.w3.org/2001/04/xmlenc#sha256",
    transforms: [
      "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
      "http://www.w3.org/2001/10/xml-exc-c14n#"
    ]
  });
  signer.computeSignature(assertionXml, {
    location: { reference: "//*[local-name(.)='Issuer']", action: "after" }
  });
  const signedAssertion = signer.getSignedXml();

  const responseXml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${responseId}" Version="2.0" IssueInstant="${now.toISOString()}" Destination="${acsUrl}"${inRespAttr}><saml:Issuer>${issuer}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>${signedAssertion}</samlp:Response>`;

  return Buffer.from(responseXml, "utf8").toString("base64");
};

const startMockSamlIdp = async () => {
  const { privateKey, certPem } = generateKeyAndCert();
  const attackerKeys = generateKeyAndCert();
  const state = {
    email: "saml-user@samlcorp.example.com",
    groups: [] as string[],
    useForgedKey: false
  };
  let port = 0;

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url ?? "/", `http://127.0.0.1:${port}`);
    if (reqUrl.pathname === "/saml/sso") {
      const samlReq = reqUrl.searchParams.get("SAMLRequest") ?? "";
      const relayState = reqUrl.searchParams.get("RelayState") ?? "";
      const inflated = zlib.inflateRawSync(Buffer.from(samlReq, "base64")).toString("utf8");
      const reqId = inflated.match(/ID="([^"]+)"/)?.[1];
      const acsUrl = inflated.match(/AssertionConsumerServiceURL="([^"]+)"/)?.[1] ?? "";
      const audience = inflated.match(/<saml:Issuer[^>]*>([^<]+)<\/saml:Issuer>/)?.[1] ?? "";

      const keys = state.useForgedKey ? attackerKeys : { privateKey, certPem };
      const samlResponse = buildSignedSamlResponseBase64({
        privateKey: keys.privateKey,
        certPem: keys.certPem,
        issuer: `http://127.0.0.1:${port}/entity`,
        audience,
        acsUrl,
        inResponseTo: reqId,
        email: state.email,
        groups: state.groups
      });

      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(`<!doctype html><html><body>
        <form id="saml-form" method="POST" action="${acsUrl}">
          <input type="hidden" name="SAMLResponse" value="${samlResponse}" />
          <input type="hidden" name="RelayState" value="${relayState}" />
          <button type="submit">Continue</button>
        </form>
        <script>document.getElementById('saml-form').submit();</script>
      </body></html>`);
      return;
    }

    res.writeHead(404);
    res.end("Not Found");
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (addr && typeof addr === "object") port = addr.port;
      resolve();
    });
  });

  return {
    port,
    state,
    certPem,
    entryPoint: `http://127.0.0.1:${port}/saml/sso`,
    idpIssuer: `http://127.0.0.1:${port}/entity`,
    close: () => new Promise<void>((resolve) => server.close(() => resolve()))
  };
};

test.describe("CE SAML 2.0 SSO E2E", () => {
  test.beforeAll(() => {
    fs.rmSync(SCREENSHOT_DIR, { recursive: true, force: true });
    fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
  });

  test("verifies SAML 2.0 config, SP metadata XML, RS256 XML-DSig login, group sync, forged cert rejection, and domain restriction", async ({
    page,
    browser
  }) => {
    const idp = await startMockSamlIdp();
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

      // 2. Configure CE SAML 2.0 SSO in Organization Settings -> SSO tab
      await page.goto(`${BASE_URL}/organizations/${org.id}/settings?selectedTab=sso-settings`);
      const samlSection = page.getByTestId("ce-saml-sso-section");
      await expect(samlSection).toBeVisible({ timeout: 25_000 });
      await samlSection.scrollIntoViewIfNeeded();

      await page.locator("#ce-saml-display-name").fill("CE Mock SAML 2.0");
      await page.locator("#ce-saml-entry-point").fill(idp.entryPoint);
      await page.locator("#ce-saml-idp-issuer").fill(idp.idpIssuer);
      await page.locator("#ce-saml-idp-cert").fill(idp.certPem);
      await page.locator("#ce-saml-allowed-domains").fill("samlcorp.example.com");
      if (!(await page.locator("#ce-saml-active").isChecked())) {
        await page.locator("#ce-saml-active").check();
      }
      if (!(await page.locator("#ce-saml-sync-groups").isChecked())) {
        await page.locator("#ce-saml-sync-groups").check();
      }
      await samlSection.getByRole("button", { name: "Save CE SAML Config" }).click();
      await expect(samlSection.getByText("Active (SAML 2.0)")).toBeVisible({ timeout: 10_000 });
      await expect(samlSection.getByText(/SHA-256:/)).toBeVisible({ timeout: 10_000 });
      await samlSection.scrollIntoViewIfNeeded();
      await page.screenshot({
        path: path.join(SCREENSHOT_DIR, "01-org-ce-saml-sso-settings.png")
      });

      // 2b. Verify SP Metadata XML endpoint
      const metaPage = await browser.newPage();
      const metaRes = await metaPage.goto(`${BASE_URL}/api/v1/ce/sso/saml/metadata/${org.slug}`, {
        waitUntil: "domcontentloaded"
      });
      expect(metaRes?.status()).toBe(200);
      const metaText = await metaRes!.text();
      expect(metaText).toContain("EntityDescriptor");
      expect(metaText).toContain(`/api/v1/ce/sso/saml/acs/${org.slug}`);
      await metaPage.screenshot({
        path: path.join(SCREENSHOT_DIR, "02-sp-metadata-xml.png")
      });
      await metaPage.close();

      // Create CE group for SAML group sync verification
      const syncGroupSlug = `saml-sync-${suffix}`;
      const createGroupRes = await page.request.post(`${BASE_URL}/api/v4/ce/access-control/groups`, {
        headers: authHeaders,
        data: { name: `SAML Sync ${suffix}`, slug: syncGroupSlug }
      });
      expect(createGroupRes.ok()).toBeTruthy();
      const { group: syncGroup } = (await createGroupRes.json()) as { group: { id: string } };

      // 3. Fresh browser context -> Native View SSO options -> SAML -> Work Email -> Dashboard
      idp.state.email = `saml-user-${suffix}@samlcorp.example.com`;
      idp.state.groups = [syncGroupSlug];
      idp.state.useForgedKey = false;

      const samlContext = await browser.newContext();
      const samlPage = await samlContext.newPage();
      await samlPage.goto(`${BASE_URL}/login`, { waitUntil: "domcontentloaded" });
      await samlPage.getByText("View SSO options").click();
      await expect(samlPage.getByRole("button", { name: "SAML" })).toBeVisible({ timeout: 15_000 });
      await samlPage.screenshot({
        path: path.join(SCREENSHOT_DIR, "03a-login-view-sso-saml.png"),
        fullPage: true
      });
      await samlPage.getByRole("button", { name: "SAML" }).click();
      await samlPage.waitForURL((url) => url.pathname.includes("/login/saml"), { timeout: 15_000 });
      await samlPage.locator("#saml-work-email").fill(idp.state.email);
      await samlPage.screenshot({
        path: path.join(SCREENSHOT_DIR, "03b-login-saml-work-email.png"),
        fullPage: true
      });
      await samlPage.getByRole("button", { name: "Continue with SAML" }).click();

      await samlPage.waitForURL(
        (url) =>
          url.pathname.includes("/organizations/") ||
          url.pathname.includes("/login/select-organization"),
        { timeout: 30_000 }
      );
      await expect(samlPage.getByText("CE Test Org").first()).toBeVisible({ timeout: 25_000 });
      const samlTokenRes = await samlPage.request.post(`${BASE_URL}/api/v1/auth/token`);
      expect(samlTokenRes.ok()).toBeTruthy();
      await samlPage.screenshot({
        path: path.join(SCREENSHOT_DIR, "04a-saml-sso-logged-in-dashboard.png"),
        fullPage: true
      });
      await samlContext.close();

      // 4. Verify SAML group sync in UI + screenshot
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
        path: path.join(SCREENSHOT_DIR, "04b-saml-synced-group-members.png")
      });

      await page.request.delete(`${BASE_URL}/api/v4/ce/access-control/groups/${syncGroup.id}`, {
        headers: authHeaders
      });

      // 5. Disallowed email domain redirects browser to /login with error banner + screenshot
      idp.state.email = `blocked-${suffix}@evil-saml.org`;
      const blockedContext = await browser.newContext();
      const blockedPage = await blockedContext.newPage();
      await blockedPage.goto(`${BASE_URL}/api/v1/ce/sso/saml/login/${org.slug}`, {
        waitUntil: "domcontentloaded"
      });
      await blockedPage.waitForURL((url) => url.pathname.includes("/login"), { timeout: 15_000 });
      const errBanner = blockedPage.getByTestId("ce-sso-error-banner");
      await expect(errBanner).toBeVisible({ timeout: 15_000 });
      await expect(errBanner).toContainText("not allowed");
      await blockedPage.screenshot({
        path: path.join(SCREENSHOT_DIR, "05-saml-disallowed-domain-rejected.png"),
        fullPage: true
      });
      await blockedContext.close();

      // 6. Forged XML-DSig signature redirects browser to /login with verification error
      idp.state.email = `forged-${suffix}@samlcorp.example.com`;
      idp.state.useForgedKey = true;
      const forgedContext = await browser.newContext();
      const forgedPage = await forgedContext.newPage();
      await forgedPage.goto(`${BASE_URL}/api/v1/ce/sso/saml/login/${org.slug}`, {
        waitUntil: "domcontentloaded"
      });
      await forgedPage.waitForURL((url) => url.pathname.includes("/login"), { timeout: 15_000 });
      await expect(forgedPage.getByTestId("ce-sso-error-banner")).toContainText(
        /SAML assertion verification failed/i
      );
      await forgedContext.close();

      // 7. Clean up via v4 public CE API
      const delRes = await page.request.delete(`${BASE_URL}/api/v4/ce/sso/saml/config`, {
        headers: authHeaders
      });
      expect(delRes.ok()).toBeTruthy();
    } finally {
      await idp.close();
    }
  });
});
