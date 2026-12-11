import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { describe, expect, it, vi } from "vitest";
import { SignedXml } from "xml-crypto";

import { TActorContext } from "@app/domains/lib/actor-context";
import {
  OrgPermissionActions,
  OrgPermissionSubjects,
  TOrgPermissionService
} from "@app/domains/platform/organizations/ce/module";
import { ActorType, AuthMethod, AuthMode } from "@app/lib/auth/actor-types";
import { BadRequestError, ForbiddenRequestError } from "@app/lib/errors";

import { TCeSamlConfigRow, TCeSamlConfigUpsertData, TSamlSsoCeDALFactory } from "./saml-sso-ce-dal";
import { samlSsoCeServiceFactory } from "./saml-sso-ce-service";

const generateKeyAndCert = () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ce-saml-test-"));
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
        "/CN=mock-saml-idp.example.com"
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

  const assertionXml = `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${assertionId}" IssueInstant="${now.toISOString()}" Version="2.0"><saml:Issuer>${issuer}</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${email}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData${inRespAttr} NotOnOrAfter="${notOnOrAfter}" Recipient="${acsUrl}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="${notBefore}" NotOnOrAfter="${notOnOrAfter}"><saml:AudienceRestriction><saml:Audience>${audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="${now.toISOString()}" SessionIndex="${assertionId}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>${email}</saml:AttributeValue></saml:Attribute><saml:Attribute Name="firstName"><saml:AttributeValue>SAML</saml:AttributeValue></saml:Attribute><saml:Attribute Name="lastName"><saml:AttributeValue>User</saml:AttributeValue></saml:Attribute>${groupsAttrXml}</saml:AttributeStatement></saml:Assertion>`;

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

const makeActor = (): TActorContext =>
  ({
    type: ActorType.USER,
    id: "user-1",
    org: { id: "org-1", name: "Acme", rootId: "org-1" },
    authMethod: AuthMethod.EMAIL,
    authMode: AuthMode.JWT
  }) as unknown as TActorContext;

const fullSsoPerm = {
  assert: ({ action, subject }: { action: OrgPermissionActions; subject: OrgPermissionSubjects }) => {
    const allowed =
      subject === OrgPermissionSubjects.Sso &&
      [OrgPermissionActions.Read, OrgPermissionActions.Edit, OrgPermissionActions.Delete].includes(action);
    if (!allowed) throw new Error("You do not have permission");
  }
} as unknown as Awaited<ReturnType<TOrgPermissionService["getOrgPermission"]>>;

const makeMemoryKeyStore = () => {
  const store = new Map<string, string>();
  return {
    setItemWithExpiry: vi.fn(
      async (key: string, _ttl: string | number, value: string | number | Buffer) => {
        store.set(key, String(value));
        return "OK" as const;
      }
    ),
    setItemWithExpiryNX: vi.fn(
      async (key: string, _ttl: string | number, value: string | number | Buffer) => {
        if (store.has(key)) return null;
        store.set(key, String(value));
        return "OK" as const;
      }
    ),
    getItemPrimary: vi.fn(async (key: string) => store.get(key) ?? null),
    deleteItem: vi.fn(async (key: string) => (store.delete(key) ? 1 : 0))
  };
};

describe("samlSsoCeService", () => {
  const { privateKey, certPem } = generateKeyAndCert();
  const attackerKeys = generateKeyAndCert();
  const acsUrl = "https://app.example.com/api/v1/ce/sso/saml/acs/acme";
  const spIssuer = "https://app.example.com/api/v1/ce/sso/saml/metadata/acme";
  const idpIssuer = "https://idp.example.com/entity";

  const makeRow = (overrides: Partial<TCeSamlConfigRow> = {}): TCeSamlConfigRow => ({
    id: "saml-cfg-1",
    orgId: "org-1",
    isActive: true,
    displayName: "Corp SAML",
    entryPoint: "https://idp.example.com/saml/sso",
    issuer: spIssuer,
    idpIssuer,
    encryptedIdpCert: Buffer.from(`enc:${certPem}`),
    certFingerprint: "AA:BB",
    certNotAfter: new Date("2030-01-01T00:00:00.000Z"),
    emailAttribute: "email",
    firstNameAttribute: "firstName",
    lastNameAttribute: "lastName",
    groupsAttribute: "groups",
    allowedEmailDomains: "corp.example.com",
    manageGroupMemberships: true,
    allowIdpInitiated: false,
    wantAssertionsSigned: true,
    createdAt: new Date("2026-01-01T00:00:00.000Z"),
    updatedAt: new Date("2026-01-01T00:00:00.000Z"),
    ...overrides
  });

  const makeService = (row: TCeSamlConfigRow) => {
    const keyStore = makeMemoryKeyStore();
    const provisionAndIssueTokens = vi.fn().mockResolvedValue({
      user: { id: "u-1", email: "alice@corp.example.com", firstName: "SAML", lastName: "User" },
      tokens: { access: "acc-jwt", refresh: "ref-jwt" }
    });
    const dal: TSamlSsoCeDALFactory = {
      findByOrgId: vi.fn(async () => row),
      findByOrgSlug: vi.fn(async () => ({ config: row, orgSlug: "acme" })),
      findActiveByEmailDomain: vi.fn(async () => ({ config: row, orgSlug: "acme" })),
      upsert: vi.fn(async (_orgId: string, data: TCeSamlConfigUpsertData) =>
        makeRow({ ...data, encryptedIdpCert: data.encryptedIdpCert ?? row.encryptedIdpCert })
      ),
      deleteByOrgId: vi.fn(async () => true)
    };
    const service = samlSsoCeServiceFactory({
      samlSsoCeDAL: dal,
      orgPermissionService: { getOrgPermission: vi.fn().mockResolvedValue(fullSsoPerm) },
      kmsDataKeyService: {
        createCipherPairWithDataKey: vi.fn().mockResolvedValue({
          encryptor: ({ plainText }: { plainText: Buffer }) => ({
            cipherTextBlob: Buffer.concat([Buffer.from("enc:"), plainText])
          }),
          decryptor: ({ cipherTextBlob }: { cipherTextBlob: Buffer }) =>
            Buffer.from(cipherTextBlob.toString("utf8").replace(/^enc:/, ""))
        })
      },
      keyStore,
      ssoCeSessionService: { provisionAndIssueTokens },
      allowInsecureUrls: false
    });
    return { service, provisionAndIssueTokens };
  };

  it("generates SP metadata XML with EntityID and ACS URL", async () => {
    const { service } = makeService(makeRow());
    const xml = await service.getSpMetadata({ orgSlug: "acme", acsUrl });
    expect(xml).toContain(`entityID="${spIssuer}"`);
    expect(xml).toContain(acsUrl);
  });

  it("verifies SP-initiated RS256 XML-DSig SAML response, syncs groups, and blocks replay", async () => {
    const { service, provisionAndIssueTokens } = makeService(makeRow());
    const { authorizeUrl } = await service.initiateLogin({ orgSlug: "acme", acsUrl });
    const samlRequestParam = new URL(authorizeUrl).searchParams.get("SAMLRequest") ?? "";
    const inflated = zlib.inflateRawSync(Buffer.from(samlRequestParam, "base64")).toString("utf8");
    const reqIdMatch = inflated.match(/ID="([^"]+)"/);
    expect(reqIdMatch).toBeTruthy();

    const samlResponse = buildSignedSamlResponseBase64({
      privateKey,
      certPem,
      issuer: idpIssuer,
      audience: spIssuer,
      acsUrl,
      inResponseTo: reqIdMatch![1],
      email: "alice@corp.example.com",
      groups: ["platform-eng"]
    });

    const result = await service.handleAcsCallback({
      orgSlug: "acme",
      acsUrl,
      samlResponse,
      ip: "127.0.0.1",
      userAgent: "Vitest"
    });
    expect(result.tokens.access).toBe("acc-jwt");
    expect(provisionAndIssueTokens).toHaveBeenCalledWith(
      expect.objectContaining({
        email: "alice@corp.example.com",
        externalId: "alice@corp.example.com",
        groups: ["platform-eng"],
        manageGroupMemberships: true
      })
    );

    // Replay of the exact same SAMLResponse must fail
    await expect(
      service.handleAcsCallback({
        orgSlug: "acme",
        acsUrl,
        samlResponse,
        ip: "127.0.0.1",
        userAgent: "Vitest"
      })
    ).rejects.toThrow(BadRequestError);
  });

  it("rejects forged signature, IdP-initiated when disabled, and disallowed email domain", async () => {
    const { service } = makeService(makeRow({ allowIdpInitiated: false }));
    const { authorizeUrl } = await service.initiateLogin({ orgSlug: "acme", acsUrl });
    const samlRequestParam = new URL(authorizeUrl).searchParams.get("SAMLRequest") ?? "";
    const inflated = zlib.inflateRawSync(Buffer.from(samlRequestParam, "base64")).toString("utf8");
    const reqId = inflated.match(/ID="([^"]+)"/)![1];

    // Forged signature with attacker's key
    const forgedResp = buildSignedSamlResponseBase64({
      privateKey: attackerKeys.privateKey,
      certPem: attackerKeys.certPem,
      issuer: idpIssuer,
      audience: spIssuer,
      acsUrl,
      inResponseTo: reqId,
      email: "alice@corp.example.com"
    });
    await expect(
      service.handleAcsCallback({
        orgSlug: "acme",
        acsUrl,
        samlResponse: forgedResp,
        ip: "127.0.0.1",
        userAgent: "Vitest"
      })
    ).rejects.toThrow(BadRequestError);

    // IdP-initiated (no InResponseTo) must be rejected when allowIdpInitiated=false
    const idpInitResp = buildSignedSamlResponseBase64({
      privateKey,
      certPem,
      issuer: idpIssuer,
      audience: spIssuer,
      acsUrl,
      email: "alice@corp.example.com"
    });
    await expect(
      service.handleAcsCallback({
        orgSlug: "acme",
        acsUrl,
        samlResponse: idpInitResp,
        ip: "127.0.0.1",
        userAgent: "Vitest"
      })
    ).rejects.toThrow(BadRequestError);

    // Disallowed email domain must return ForbiddenRequestError (403)
    const { authorizeUrl: authUrl2 } = await service.initiateLogin({ orgSlug: "acme", acsUrl });
    const reqId2 = zlib
      .inflateRawSync(Buffer.from(new URL(authUrl2).searchParams.get("SAMLRequest") ?? "", "base64"))
      .toString("utf8")
      .match(/ID="([^"]+)"/)![1];
    const badDomainResp = buildSignedSamlResponseBase64({
      privateKey,
      certPem,
      issuer: idpIssuer,
      audience: spIssuer,
      acsUrl,
      inResponseTo: reqId2,
      email: "intruder@evil.org"
    });
    await expect(
      service.handleAcsCallback({
        orgSlug: "acme",
        acsUrl,
        samlResponse: badDomainResp,
        ip: "127.0.0.1",
        userAgent: "Vitest"
      })
    ).rejects.toThrow(ForbiddenRequestError);
  });

  it("encrypts IdP certificate on upsert and never returns raw cert", async () => {
    const { service } = makeService(makeRow());
    const saved = await service.upsertConfig({
      actor: makeActor(),
      isActive: true,
      displayName: "Corp SAML",
      entryPoint: "https://idp.example.com/saml/sso",
      issuer: spIssuer,
      idpCert: certPem,
      emailAttribute: "email",
      firstNameAttribute: "firstName",
      lastNameAttribute: "lastName",
      groupsAttribute: "groups",
      manageGroupMemberships: false,
      allowIdpInitiated: false,
      wantAssertionsSigned: true
    });
    expect(saved.hasIdpCert).toBe(true);
    expect("encryptedIdpCert" in saved).toBe(false);
    expect("idpCert" in saved).toBe(false);
  });
});
