import { BadRequestError } from "@app/lib/errors";

import { TApprovalPolicySecretEnvironmentDALFactory } from "./approval-policy-dal";
import { ApprovalPolicyScope, ApprovalPolicyType, EnforcementLevel } from "./approval-policy-enums";
import { TApprovalPolicyServiceFactory } from "./approval-policy-service";
import {
  ApprovalPolicyStep,
  PolicyBypasser,
  TApprovalActorContext,
  TApprovalPolicyConstraints
} from "./approval-policy-types";

type TProjectEnvLookup = {
  find: (filter: { projectId: string }) => Promise<{ id: string; slug: string }[]>;
};

type TDep = {
  approvalPolicyService: Pick<
    TApprovalPolicyServiceFactory,
    "create" | "list" | "getById" | "updateById" | "deleteById"
  >;
  approvalPolicySecretEnvironmentDAL: Pick<TApprovalPolicySecretEnvironmentDALFactory, "create" | "delete" | "find">;
  projectEnvDAL: TProjectEnvLookup;
};

type TEnvironmentBinding = { id: string; slug: string; secretPath: string };

export type TEnvBoundPolicyService<C extends TApprovalPolicyConstraints> = ReturnType<
  typeof envBoundPolicyServiceFactory<C>
>;

// Policies that govern environments and a secret path keep that binding in approval_policy_secret_environments, which
// the shared policy CRUD cannot write, so each type gets its own routes over this service.
export const envBoundPolicyServiceFactory = <C extends TApprovalPolicyConstraints>(
  policyType: ApprovalPolicyType,
  { approvalPolicyService, approvalPolicySecretEnvironmentDAL, projectEnvDAL }: TDep
) => {
  const $resolveEnvironments = async (projectId: string, slugs: string[]) => {
    const environments = await projectEnvDAL.find({ projectId });
    const bySlug = new Map(environments.map((env) => [env.slug, env]));
    const missing = [...new Set(slugs)].filter((slug) => !bySlug.has(slug));
    if (missing.length) {
      throw new BadRequestError({
        message: `Environment${missing.length === 1 ? "" : "s"} not found in this project: ${missing.join(", ")}`
      });
    }
    return [...new Set(slugs)].map((slug) => bySlug.get(slug) as { id: string; slug: string });
  };

  const $bindings = async (projectId: string, policyIds: string[]) => {
    const [environments, rows] = await Promise.all([
      projectEnvDAL.find({ projectId }),
      Promise.all(policyIds.map((policyId) => approvalPolicySecretEnvironmentDAL.find({ policyId })))
    ]);
    const slugById = new Map(environments.map((env) => [env.id, env.slug]));
    return new Map<string, TEnvironmentBinding[]>(
      policyIds.map((policyId, index) => [
        policyId,
        rows[index].flatMap((row) =>
          slugById.has(row.envId)
            ? [{ id: row.envId, slug: slugById.get(row.envId) as string, secretPath: row.secretPath }]
            : []
        )
      ])
    );
  };

  const $replaceBindings = async (policyId: string, environments: { id: string }[], secretPath: string) => {
    await approvalPolicySecretEnvironmentDAL.delete({ policyId });
    for (const env of environments) {
      // Sequential on purpose: each row is one insert on a small pool.
      // eslint-disable-next-line no-await-in-loop
      await approvalPolicySecretEnvironmentDAL.create({ policyId, envId: env.id, secretPath });
    }
  };

  const createPolicy = async ({
    actor,
    projectId,
    name,
    environments,
    secretPath,
    steps,
    constraints,
    enforcementLevel,
    bypassers
  }: {
    actor: TApprovalActorContext;
    projectId: string;
    name: string;
    environments: string[];
    secretPath: string;
    steps: ApprovalPolicyStep[];
    constraints: C;
    enforcementLevel?: EnforcementLevel;
    bypassers?: PolicyBypasser[];
  }) => {
    const resolved = await $resolveEnvironments(projectId, environments);

    const { policy } = await approvalPolicyService.create(
      policyType,
      {
        scope: ApprovalPolicyScope.Project,
        scopeId: projectId,
        name,
        conditions: {},
        constraints,
        steps,
        enforcementLevel,
        bypassers
      },
      actor
    );

    try {
      await $replaceBindings(policy.id, resolved, secretPath);
    } catch (error) {
      await approvalPolicyService.deleteById(policy.id, actor, policyType);
      throw error;
    }

    return { policy: { ...policy, environments: resolved.map((env) => ({ id: env.id, slug: env.slug, secretPath })) } };
  };

  const listPolicies = async ({ actor, projectId }: { actor: TApprovalActorContext; projectId: string }) => {
    const { policies } = await approvalPolicyService.list(policyType, ApprovalPolicyScope.Project, projectId, actor);
    const bindings = await $bindings(
      projectId,
      policies.map((policy) => policy.id)
    );
    return {
      policies: policies.map((policy) => ({ ...policy, environments: bindings.get(policy.id) ?? [] }))
    };
  };

  const updatePolicy = async ({
    actor,
    policyId,
    environments,
    secretPath,
    ...changes
  }: {
    actor: TApprovalActorContext;
    policyId: string;
    name?: string;
    environments?: string[];
    secretPath?: string;
    steps?: ApprovalPolicyStep[];
    constraints?: C;
    enforcementLevel?: EnforcementLevel;
    bypassers?: PolicyBypasser[];
  }) => {
    const { policy: current } = await approvalPolicyService.getById(policyId, actor, policyType);
    const resolved = environments ? await $resolveEnvironments(current.projectId, environments) : null;

    const { policy } = await approvalPolicyService.updateById(policyId, changes, actor, policyType);

    if (resolved || secretPath !== undefined) {
      const existing = (await $bindings(current.projectId, [policyId])).get(policyId) ?? [];
      await $replaceBindings(policyId, resolved ?? existing, secretPath ?? existing[0]?.secretPath ?? "/");
    }

    const bindings = (await $bindings(current.projectId, [policyId])).get(policyId) ?? [];
    return { policy: { ...policy, environments: bindings } };
  };

  const deletePolicy = async ({ actor, policyId }: { actor: TApprovalActorContext; policyId: string }) =>
    approvalPolicyService.deleteById(policyId, actor, policyType);

  return { resolveEnvironments: $resolveEnvironments, createPolicy, listPolicies, updatePolicy, deletePolicy };
};
