import { vi } from "vitest";

import { Permission } from "@app/domains/platform/access-control/ce/module";

import { AlertPermissionAction, AlertTriggerType, TAlertContext } from "../alert-types";
import { TSamlCertificateRef } from "./saml-certificate-alert-dal";
import {
  SAML_CERTIFICATE_EXPIRY_EVENT,
  SAML_CERTIFICATE_RESOURCE_TYPE,
  samlCertificateAlertProviderFactory
} from "./saml-certificate-alert-provider";

vi.mock("@app/lib/config/env", () => ({
  getConfig: () => ({ SITE_URL: "https://app.infisical.com" })
}));

const CERT: TSamlCertificateRef = {
  id: "9b1e0d2e-1c4b-4f7a-9a3e-2b5d7c9e1f01",
  displayName: "Okta",
  certNotAfter: new Date("2027-01-10T00:00:00.000Z")
};

const buildProvider = (opts: { certs?: TSamlCertificateRef[]; rules?: { action: string; subject: string }[] } = {}) => {
  const findExpiringCertificates = vi.fn(async () => opts.certs ?? [CERT]);
  const provider = samlCertificateAlertProviderFactory({
    samlCertificateAlertDAL: { findExpiringCertificates },
    orgPermissionService: {
      getOrgPermission: async () =>
        Permission.fromRules({
          rules: (opts.rules ?? [
            { action: "read", subject: "sso" },
            { action: "edit", subject: "sso" }
          ]) as never
        })
    } as never
  });
  return { provider, findExpiringCertificates };
};

const alertContext: TAlertContext = {
  id: "alert-1",
  name: "SAML cert",
  orgId: "org-1",
  projectId: null,
  resourceType: SAML_CERTIFICATE_RESOURCE_TYPE,
  resourceId: null,
  eventType: SAML_CERTIFICATE_EXPIRY_EVENT,
  condition: { alertBefore: "30d" }
};

describe("samlCertificateAlertProvider", () => {
  it("declares one scheduled expiry event for the saml.certificate resource type", () => {
    const { provider } = buildProvider();
    expect(provider.resourceType).toBe("saml.certificate");
    expect(provider.events).toHaveLength(1);
    expect(provider.events[0].triggerType).toBe(AlertTriggerType.Scheduled);
    expect(provider.events[0].conditionSchema.safeParse({ alertBefore: "14d" }).success).toBe(true);
    expect(provider.events[0].conditionSchema.safeParse({ alertBefore: "0d" }).success).toBe(false);
    expect(provider.events[0].conditionSchema.safeParse({ alertBefore: "soon" }).success).toBe(false);
  });

  it("scans the window alertBefore plus the daily lead and returns the soonest expiry first", async () => {
    const later: TSamlCertificateRef = { ...CERT, id: "2", certNotAfter: new Date("2027-02-01T00:00:00.000Z") };
    const { provider, findExpiringCertificates } = buildProvider({ certs: [later, CERT] });
    const asOf = new Date("2026-12-20T00:00:00.000Z");

    const targets = await provider.findScheduledTargets({
      orgId: "org-1",
      eventType: SAML_CERTIFICATE_EXPIRY_EVENT,
      condition: { alertBefore: "30d" },
      asOf
    });

    expect(findExpiringCertificates).toHaveBeenCalledWith({
      orgId: "org-1",
      alertBeforeInterval: "30 days",
      leadInterval: "1 day",
      asOf
    });
    expect(targets.map((t) => t.id)).toEqual([CERT.id, "2"]);
  });

  it("builds an expiry payload that names the configuration and its expiry", () => {
    const { provider } = buildProvider();
    const payload = provider.buildPayload(alertContext, [CERT], "https://app.infisical.com/x");
    expect(payload.eventKey).toBe(SAML_CERTIFICATE_EXPIRY_EVENT);
    expect(payload.alert.viewUrl).toBe("https://app.infisical.com/x");
    expect(payload.items[0]).toMatchObject({ id: CERT.id, title: "Okta" });
  });

  it("links to the organization's SSO settings", async () => {
    const { provider } = buildProvider();
    expect(await provider.buildViewUrl(alertContext)).toBe(
      "https://app.infisical.com/organizations/org-1/settings?selectedTab=security"
    );
  });

  it("refuses project scope and single-resource targeting", async () => {
    const { provider } = buildProvider();
    await expect(provider.assertResourceInScope({ orgId: "org-1", projectId: "p" })).rejects.toThrow();
    await expect(provider.assertResourceInScope({ orgId: "org-1", resourceId: "r" })).rejects.toThrow();
    await expect(provider.assertResourceInScope({ orgId: "org-1" })).resolves.toBeUndefined();
  });

  it("requires SSO read to view and SSO edit to change alerts", async () => {
    const readOnly = buildProvider({ rules: [{ action: "read", subject: "sso" }] }).provider;
    const base = { orgId: "org-1", actor: {} as never };
    await expect(readOnly.assertPermission({ ...base, action: AlertPermissionAction.Read })).resolves.toBeUndefined();
    await expect(readOnly.assertPermission({ ...base, action: AlertPermissionAction.Create })).rejects.toThrow();
    await expect(readOnly.assertPermission({ ...base, action: AlertPermissionAction.Delete })).rejects.toThrow();
  });
});
