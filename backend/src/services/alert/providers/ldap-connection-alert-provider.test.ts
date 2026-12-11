import { vi } from "vitest";

import { Permission } from "@app/domains/platform/access-control/ce/module";

import {
  LDAP_CONNECTION_HEALTH_FAILED_EVENT,
  LDAP_CONNECTION_RESOURCE_TYPE
} from "../../ldap-sso-ce/ldap-sso-ce-health";
import { AlertPermissionAction, AlertTriggerType, TAlertContext } from "../alert-types";
import { ldapConnectionAlertProviderFactory } from "./ldap-connection-alert-provider";

vi.mock("@app/lib/config/env", () => ({
  getConfig: () => ({ SITE_URL: "https://app.infisical.com" })
}));

const CONFIG = { id: "cfg-1", orgId: "org-1", url: "ldaps://ldap.example.com", isActive: true };

const build = (
  rules: { action: string; subject: string }[] = [
    { action: "read", subject: "sso" },
    { action: "edit", subject: "sso" }
  ]
) =>
  ldapConnectionAlertProviderFactory({
    ldapSsoCeDAL: { findByOrgId: vi.fn(async (orgId: string) => (orgId === "org-1" ? CONFIG : null)) } as never,
    orgPermissionService: {
      getOrgPermission: async () => Permission.fromRules({ rules: rules as never })
    } as never
  });

const alert: TAlertContext = {
  id: "a1",
  name: "LDAP down",
  orgId: "org-1",
  projectId: null,
  resourceType: LDAP_CONNECTION_RESOURCE_TYPE,
  resourceId: null,
  eventType: LDAP_CONNECTION_HEALTH_FAILED_EVENT,
  condition: null
};

describe("ldap-connection alert provider", () => {
  it("declares one event-triggered, org-wide event", () => {
    const provider = build();
    expect(provider.resourceType).toBe("ldap.connection");
    expect(provider.supportsScopeWideAlerts).toBe(true);
    expect(provider.events).toEqual([
      expect.objectContaining({ key: "ldap.connection.health-failed", triggerType: AlertTriggerType.Event })
    ]);
  });

  it("resolves the target for the organization and ignores other event types or organizations", async () => {
    const provider = build();
    const base = {
      orgId: "org-1",
      eventType: LDAP_CONNECTION_HEALTH_FAILED_EVENT,
      condition: null,
      targetIds: ["cfg-1"]
    };
    const found = await provider.findEventTargets!({ ...base, payload: { error: "invalid credentials" } });
    expect(found).toEqual([expect.objectContaining({ id: "cfg-1", error: "invalid credentials" })]);
    expect(await provider.findEventTargets!({ ...base, orgId: "org-2", payload: {} })).toEqual([]);
    expect(await provider.findEventTargets!({ ...base, targetIds: ["other"], payload: {} })).toEqual([]);
    expect(await provider.findEventTargets!({ ...base, eventType: "x.y", payload: {} })).toEqual([]);
  });

  it("builds a critical payload naming the directory and the error", async () => {
    const provider = build();
    const [target] = await provider.findEventTargets!({
      orgId: "org-1",
      eventType: LDAP_CONNECTION_HEALTH_FAILED_EVENT,
      condition: null,
      targetIds: ["cfg-1"],
      payload: { error: "timeout" }
    });
    const payload = provider.buildPayload(alert, [target], "https://app.infisical.com/x");
    expect(payload.severity).toBe("critical");
    expect(payload.summary).toContain("ldaps://ldap.example.com");
    expect(JSON.stringify(payload.items)).toContain("timeout");
  });

  it("refuses resource and project scoping", async () => {
    const provider = build();
    await expect(provider.assertResourceInScope({ orgId: "org-1", resourceId: "cfg-1" })).rejects.toThrow(
      /cannot target one resource/
    );
    await expect(provider.assertResourceInScope({ orgId: "org-1", projectId: "p" })).rejects.toThrow();
  });

  it("requires SSO read for reads and SSO edit to change alerts", async () => {
    const actor = {} as never;
    const input = { actor, orgId: "org-1" };
    await expect(build().assertPermission({ ...input, action: AlertPermissionAction.Read })).resolves.toBeUndefined();
    await expect(build().assertPermission({ ...input, action: AlertPermissionAction.Create })).resolves.toBeUndefined();
    await expect(
      build([{ action: "read", subject: "sso" }]).assertPermission({ ...input, action: AlertPermissionAction.Delete })
    ).rejects.toThrow();
  });
});
