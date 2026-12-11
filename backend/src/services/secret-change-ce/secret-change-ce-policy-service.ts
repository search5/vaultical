import { Knex } from "knex";

import { TApprovalPolicyDALFactory } from "@app/services/approval-policy/approval-policy-dal";
import { ApprovalPolicyType } from "@app/services/approval-policy/approval-policy-enums";
import { resolveSecretAccessPolicyForPath } from "@app/services/approval-policy/secret-access/secret-access-policy-fns";
import { TProjectEnvDALFactory } from "@app/services/project-env/project-env-dal";

import { SecretChangeCePolicyConstraintsSchema, TSecretChangeCePolicy } from "./secret-change-ce-types";

type TDep = {
  approvalPolicyDAL: Pick<TApprovalPolicyDALFactory, "findPoliciesByEnvIdAndType">;
  projectEnvDAL: Pick<TProjectEnvDALFactory, "find">;
};

export type TSecretChangeCePolicyService = ReturnType<typeof secretChangeCePolicyServiceFactory>;

export const secretChangeCePolicyServiceFactory = ({ approvalPolicyDAL, projectEnvDAL }: TDep) => {
  const $toPolicy = (
    row: Awaited<ReturnType<TDep["approvalPolicyDAL"]["findPoliciesByEnvIdAndType"]>>[number],
    envId: string
  ) => {
    const parsed = SecretChangeCePolicyConstraintsSchema.safeParse(
      (row.constraints as { constraints?: unknown } | null)?.constraints ?? {}
    );
    const constraints = parsed.success ? parsed.data : SecretChangeCePolicyConstraintsSchema.parse({});
    return {
      id: row.id,
      name: row.name,
      projectId: row.projectId as string,
      envId,
      secretPath: row.secretPath,
      createdAt: row.createdAt,
      enforcementLevel: row.enforcementLevel,
      ...constraints,
      bypassForMachineIdentities: Boolean(row.bypassForMachineIdentities)
    } satisfies TSecretChangeCePolicy;
  };

  const getSecretApprovalPolicy = async (
    projectId: string,
    environment: string,
    secretPath: string,
    tx?: Knex
  ): Promise<TSecretChangeCePolicy | null> => {
    const env = (await projectEnvDAL.find({ projectId, slug: environment }, { tx }))[0];
    if (!env) return null;
    const rows = await approvalPolicyDAL.findPoliciesByEnvIdAndType(
      { projectId, envId: env.id, type: ApprovalPolicyType.CeSecretChange },
      tx
    );
    const policy = resolveSecretAccessPolicyForPath(rows, secretPath);
    return policy ? $toPolicy(policy, env.id) : null;
  };

  const getSecretApprovalPolicyByPaths = async (
    projectId: string,
    environment: string,
    secretPaths: string[],
    tx?: Knex
  ) => {
    const result = new Map<string, TSecretChangeCePolicy | null>();
    await Promise.all(
      [...new Set(secretPaths)].map(async (path) => {
        result.set(path, await getSecretApprovalPolicy(projectId, environment, path, tx));
      })
    );
    return result;
  };

  return { getSecretApprovalPolicy, getSecretApprovalPolicyByPaths };
};
