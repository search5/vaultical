import { vi } from "vitest";

import { Permission } from "@app/domains/platform/access-control/ce/module";

import { AlertPermissionAction, AlertTriggerType, TAlertContext } from "../alert-types";
import { TScimTokenRef } from "./scim-token-alert-dal";
import {
  SCIM_TOKEN_EXPIRY_EVENT,
  SCIM_TOKEN_RESOURCE_TYPE,
  scimTokenAlertProviderFactory
} from "./scim-token-alert-provider";

vi.mock("@app/lib/config/env", () => ({
  getConfig: () => ({ SITE_URL: "https://app.infisical.com" })
}));

const TOKEN: TScimTokenRef = {
  id: "9b1e0d2e-1c4b-4f7a-9a3e-2b5d7c9e1f01",
  description: "Okta SCIM",
  tokenPrefix: "scim_ce_a1b2c3",
  expiresAt: new Date("2027-01-10T00:00:00.000Z")
};

const buildProvider = (opts: { tokens?: TScimTokenRef[]; rules?: { action: string; subject: string }[] } = {}) => {
  const findExpiringTokens = vi.fn(async () => opts.tokens ?? [TOKEN]);
  const provider = scimTokenAlertProviderFactory({
    scimTokenAlertDAL: { findExpiringTokens },
    orgPermissionService: {
      getOrgPermission: async () =>
        Permission.fromRules({
          rules: (opts.rules ?? [
            { action: "read", subject: "scim" },
            { action: "create", subject: "scim" },
            { action: "delete", subject: "scim" }
          ]) as never
        })
    } as never
  });
  return { provider, findExpiringTokens };
};

const alertContext: TAlertContext = {
  id: "alert-1",
  name: "SCIM token",
  orgId: "org-1",
  projectId: null,
  resourceType: SCIM_TOKEN_RESOURCE_TYPE,
  resourceId: null,
  eventType: SCIM_TOKEN_EXPIRY_EVENT,
  condition: { alertBefore: "14d" }
};

describe("scimTokenAlertProvider", () => {
  it("declares one scheduled expiry event for the scim.token resource type", () => {
    const { provider } = buildProvider();
    expect(provider.resourceType).toBe("scim.token");
    expect(provider.events).toHaveLength(1);
    expect(provider.events[0].triggerType).toBe(AlertTriggerType.Scheduled);
    expect(provider.events[0].conditionSchema.safeParse({ alertBefore: "14d" }).success).toBe(true);
    expect(provider.events[0].conditionSchema.safeParse({ alertBefore: "0d" }).success).toBe(false);
    expect(provider.events[0].conditionSchema.safeParse({ alertBefore: "soon" }).success).toBe(false);
  });

  it("scans the window alertBefore plus the daily lead and returns the soonest expiry first", async () => {
    const later: TScimTokenRef = { ...TOKEN, id: "2", expiresAt: new Date("2027-02-01T00:00:00.000Z") };
    const { provider, findExpiringTokens } = buildProvider({ tokens: [later, TOKEN] });
    const asOf = new Date("2026-12-20T00:00:00.000Z");

    const targets = await provider.findScheduledTargets({
      orgId: "org-1",
      eventType: SCIM_TOKEN_EXPIRY_EVENT,
      condition: { alertBefore: "14d" },
      asOf
    });

    expect(findExpiringTokens).toHaveBeenCalledWith({
      orgId: "org-1",
      alertBeforeInterval: "14 days",
      leadInterval: "1 day",
      asOf
    });
    expect(targets.map((t) => t.id)).toEqual([TOKEN.id, "2"]);
  });

  it("names the token by description and prefix but never carries a secret", () => {
    const { provider } = buildProvider();
    const payload = provider.buildPayload(alertContext, [TOKEN], "https://app.infisical.com/x");
    expect(payload.eventKey).toBe(SCIM_TOKEN_EXPIRY_EVENT);
    expect(payload.items[0]).toMatchObject({ id: TOKEN.id, title: "Okta SCIM" });
    expect(JSON.stringify(payload)).toContain("scim_ce_a1b2c3");
  });

  it("falls back to the prefix when the token has no description", () => {
    const { provider } = buildProvider();
    const payload = provider.buildPayload(alertContext, [{ ...TOKEN, description: "" }], "u");
    expect(payload.items[0].title).toBe("scim_ce_a1b2c3");
  });

  it("links to the organization's SCIM settings", async () => {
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

  it("maps alert reads, changes and deletes to the SCIM read, create and delete permissions", async () => {
    const readOnly = buildProvider({ rules: [{ action: "read", subject: "scim" }] }).provider;
    const base = { orgId: "org-1", actor: {} as never };
    await expect(readOnly.assertPermission({ ...base, action: AlertPermissionAction.Read })).resolves.toBeUndefined();
    await expect(readOnly.assertPermission({ ...base, action: AlertPermissionAction.Create })).rejects.toThrow();
    await expect(readOnly.assertPermission({ ...base, action: AlertPermissionAction.Delete })).rejects.toThrow();
  });
});
