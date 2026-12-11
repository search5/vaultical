import { describe, expect, it, vi } from "vitest";

import { ActorType } from "@app/lib/auth/actor-types";
import { ApprovalPolicyType } from "@app/services/approval-policy/approval-policy-enums";

import { isBlockedByHardPolicy, shouldApplyCePolicy } from "./secret-change-ce-fns";
import { secretChangeCePolicyServiceFactory } from "./secret-change-ce-policy-service";

const PROJECT = "proj-1";
const row = (id: string, secretPath: string, constraints: object = {}, bypassForMachineIdentities = false) => ({
  bypassForMachineIdentities,
  id,
  name: `policy-${id}`,
  projectId: PROJECT,
  secretPath,
  createdAt: new Date("2026-01-01"),
  enforcementLevel: "hard",
  constraints: { version: 1, constraints }
});

const build = (rows: ReturnType<typeof row>[], envs = [{ id: "env-prod", slug: "prod" }]) => {
  const findPoliciesByEnvIdAndType = vi.fn(async () => rows);
  const service = secretChangeCePolicyServiceFactory({
    approvalPolicyDAL: { findPoliciesByEnvIdAndType } as never,
    projectEnvDAL: { find: vi.fn(async () => envs) } as never
  });
  return { service, findPoliciesByEnvIdAndType };
};

describe("secretChangeCePolicyService", () => {
  it("returns the most specific policy for the path with its constraints", async () => {
    const { service, findPoliciesByEnvIdAndType } = build([
      row("a", "/**"),
      row("b", "/apps/**", { enforceOnSecretImports: true }, true)
    ]);

    const policy = await service.getSecretApprovalPolicy(PROJECT, "prod", "/apps/api");

    expect(findPoliciesByEnvIdAndType).toHaveBeenCalledWith(
      { projectId: PROJECT, envId: "env-prod", type: ApprovalPolicyType.CeSecretChange },
      undefined
    );
    expect(policy).toMatchObject({
      id: "b",
      envId: "env-prod",
      enforceOnSecretImports: true,
      bypassForMachineIdentities: true,
      allowedSelfApprovals: false
    });
  });

  it("returns null for an unknown environment or an ungoverned path", async () => {
    expect(await build([row("a", "/apps/**")], []).service.getSecretApprovalPolicy(PROJECT, "x", "/")).toBeNull();
    expect(await build([row("a", "/apps/**")]).service.getSecretApprovalPolicy(PROJECT, "prod", "/other")).toBeNull();
  });

  it("resolves every distinct path of a batch", async () => {
    const { service } = build([row("a", "/apps/**")]);
    const result = await service.getSecretApprovalPolicyByPaths(PROJECT, "prod", ["/apps/a", "/apps/a", "/x"]);
    expect([...result.keys()].sort()).toEqual(["/apps/a", "/x"]);
    expect(result.get("/apps/a")?.id).toBe("a");
    expect(result.get("/x")).toBeNull();
  });
});

describe("shouldApplyCePolicy", () => {
  it("skips machine identities only when the policy lets them bypass", () => {
    expect(shouldApplyCePolicy({ bypassForMachineIdentities: true }, ActorType.IDENTITY)).toBe(false);
    expect(shouldApplyCePolicy({ bypassForMachineIdentities: true }, ActorType.USER)).toBe(true);
    expect(shouldApplyCePolicy({ bypassForMachineIdentities: false }, ActorType.IDENTITY)).toBe(true);
    expect(shouldApplyCePolicy(null, ActorType.USER)).toBe(false);
  });
});

describe("isBlockedByHardPolicy", () => {
  it("blocks direct writes only under a hard policy that applies to the actor", () => {
    const hard = { enforcementLevel: "hard", bypassForMachineIdentities: false };
    expect(isBlockedByHardPolicy(hard, ActorType.USER)).toBe(true);
    expect(isBlockedByHardPolicy({ ...hard, enforcementLevel: "soft" }, ActorType.USER)).toBe(false);
    expect(isBlockedByHardPolicy({ ...hard, bypassForMachineIdentities: true }, ActorType.IDENTITY)).toBe(false);
    expect(isBlockedByHardPolicy(null, ActorType.USER)).toBe(false);
  });
});
