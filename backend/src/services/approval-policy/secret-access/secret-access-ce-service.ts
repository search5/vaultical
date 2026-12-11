import { TProjectPermissionService } from "@app/domains/platform/projects/ce/module";
import { ActorType } from "@app/lib/auth/actor-types";
import { BadRequestError, ForbiddenRequestError } from "@app/lib/errors";
import { ms } from "@app/lib/ms";
import { TUserDALFactory } from "@app/services/user/user-dal";

import { ApprovalPolicyScope, ApprovalPolicyType, EnforcementLevel } from "../approval-policy-enums";
import { TApprovalPolicyServiceFactory } from "../approval-policy-service";
import { ApprovalPolicyStep, PolicyBypasser, TApprovalActorContext } from "../approval-policy-types";
import { TApprovalPolicySecretEnvironmentDALFactory } from "../approval-policy-dal";
import { validateSecretAccessConstraints } from "./secret-access-policy-fns";
import { TSecretAccessPolicyConstraints } from "./secret-access-policy-types";

type TProjectEnvLookup = {
  find: (filter: { projectId: string }) => Promise<{ id: string; slug: string }[]>;
};

type TSecretAccessCeServiceDep = {
  approvalPolicyService: Pick<
    TApprovalPolicyServiceFactory,
    "create" | "list" | "getById" | "updateById" | "deleteById" | "matchPolicy" | "createRequestFromPolicy"
  >;
  approvalPolicySecretEnvironmentDAL: Pick<TApprovalPolicySecretEnvironmentDALFactory, "create" | "delete" | "find">;
  projectEnvDAL: TProjectEnvLookup;
  projectPermissionService: Pick<TProjectPermissionService, "getProjectPermission">;
  userDAL: Pick<TUserDALFactory, "findById">;
};

type TEnvironmentBinding = { id: string; slug: string; secretPath: string };

export type TSecretAccessCeServiceFactory = ReturnType<typeof secretAccessCeServiceFactory>;

export const secretAccessCeServiceFactory = ({
  approvalPolicyService,
  approvalPolicySecretEnvironmentDAL,
  projectEnvDAL,
  projectPermissionService,
  userDAL
}: TSecretAccessCeServiceDep) => {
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
          slugById.has(row.envId) ? [{ id: row.envId, slug: slugById.get(row.envId) as string, secretPath: row.secretPath }] : []
        )
      ])
    );
  };

  const $replaceBindings = async (
    policyId: string,
    environments: { id: string }[],
    secretPath: string
  ) => {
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
    constraints: TSecretAccessPolicyConstraints;
    enforcementLevel?: EnforcementLevel;
    bypassers?: PolicyBypasser[];
  }) => {
    const resolved = await $resolveEnvironments(projectId, environments);

    const { policy } = await approvalPolicyService.create(
      ApprovalPolicyType.SecretAccess,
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
      await approvalPolicyService.deleteById(policy.id, actor, ApprovalPolicyType.SecretAccess);
      throw error;
    }

    return { policy: { ...policy, environments: resolved.map((env) => ({ id: env.id, slug: env.slug, secretPath })) } };
  };

  const listPolicies = async ({ actor, projectId }: { actor: TApprovalActorContext; projectId: string }) => {
    const { policies } = await approvalPolicyService.list(
      ApprovalPolicyType.SecretAccess,
      ApprovalPolicyScope.Project,
      projectId,
      actor
    );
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
    constraints?: TSecretAccessPolicyConstraints;
    enforcementLevel?: EnforcementLevel;
    bypassers?: PolicyBypasser[];
  }) => {
    const { policy: current } = await approvalPolicyService.getById(policyId, actor, ApprovalPolicyType.SecretAccess);
    const resolved = environments ? await $resolveEnvironments(current.projectId, environments) : null;

    const { policy } = await approvalPolicyService.updateById(policyId, changes, actor, ApprovalPolicyType.SecretAccess);

    if (resolved || secretPath !== undefined) {
      const existing = (await $bindings(current.projectId, [policyId])).get(policyId) ?? [];
      await $replaceBindings(
        policyId,
        resolved ?? existing,
        secretPath ?? existing[0]?.secretPath ?? "/"
      );
    }

    const bindings = (await $bindings(current.projectId, [policyId])).get(policyId) ?? [];
    return { policy: { ...policy, environments: bindings } };
  };

  const deletePolicy = async ({ actor, policyId }: { actor: TApprovalActorContext; policyId: string }) =>
    approvalPolicyService.deleteById(policyId, actor, ApprovalPolicyType.SecretAccess);

  const createRequest = async ({
    actor,
    projectId,
    environment,
    secretPath,
    permissions,
    isTemporary,
    temporaryRange,
    justification
  }: {
    actor: TApprovalActorContext;
    projectId: string;
    environment: string;
    secretPath: string;
    permissions: unknown;
    isTemporary: boolean;
    temporaryRange?: string | null;
    justification?: string | null;
  }) => {
    if (actor.type !== ActorType.USER) {
      throw new BadRequestError({ message: "Only users can request secret access" });
    }
    await projectPermissionService.getProjectPermission({ actor, projectId });

    const [env] = await $resolveEnvironments(projectId, [environment]);

    const policy = await approvalPolicyService.matchPolicy(ApprovalPolicyType.SecretAccess, projectId, {
      envId: env.id,
      secretPath,
      permissions,
      isTemporary
    });
    if (!policy) {
      throw new ForbiddenRequestError({
        message: "No policy governs this environment and secret path, so you can access it without a request"
      });
    }

    const { constraints } = policy.constraints as { constraints: TSecretAccessPolicyConstraints };
    if (constraints.requireJustification && !justification?.trim()) {
      throw new BadRequestError({ message: "This policy requires a justification for access requests" });
    }

    const requestData = { permissions, isTemporary, temporaryRange: temporaryRange ?? null };
    const validation = validateSecretAccessConstraints(constraints, requestData);
    if (!validation.valid) {
      throw new BadRequestError({ message: `Policy constraints not met: ${validation.errors?.join("; ")}` });
    }

    const user = await userDAL.findById(actor.id);
    if (!user) throw new BadRequestError({ message: "Requester not found" });

    const { request, notifyApprovers } = await approvalPolicyService.createRequestFromPolicy({
      projectId,
      organizationId: policy.organizationId,
      policy,
      requestData,
      justification: justification ?? null,
      expiresAt: constraints.requestExpirationTime ? new Date(Date.now() + ms(constraints.requestExpirationTime)) : null,
      requesterUserId: actor.id,
      requesterName: [user.firstName, user.lastName].filter(Boolean).join(" ") || user.username,
      requesterEmail: user.email ?? user.username
    });
    await notifyApprovers();

    return { request };
  };

  return { createPolicy, listPolicies, updatePolicy, deletePolicy, createRequest };
};
