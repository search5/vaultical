import { z } from "zod";

import { AuthMode } from "@app/lib/auth/actor-types";
import { readLimit, writeLimit } from "@app/server/config/rateLimiter";
import { verifyAuth } from "@app/server/plugins/auth/verify-auth";
import {
  AvCeApprovalConditionsSchema,
  AvCeApprovalConstraintsSchema
} from "@app/services/agent-vault-ce-approval/agent-vault-ce-approval-types";
import {
  BaseCreateApprovalPolicySchema,
  BaseUpdateApprovalPolicySchema
} from "@app/services/approval-policy/approval-policy-schemas";

const ProjectParamSchema = z.object({ projectId: z.string().uuid() });
const PolicyParamSchema = z.object({ policyId: z.string().uuid() });

const CreatePolicyBodySchema = BaseCreateApprovalPolicySchema.pick({
  name: true,
  steps: true,
  enforcementLevel: true,
  bypassers: true
}).extend({
  hookId: AvCeApprovalConditionsSchema.shape.hookId,
  constraints: AvCeApprovalConstraintsSchema
});

const UpdatePolicyBodySchema = BaseUpdateApprovalPolicySchema.pick({
  name: true,
  steps: true,
  enforcementLevel: true,
  bypassers: true
}).extend({ constraints: AvCeApprovalConstraintsSchema.optional() });

const registerAgentVaultApprovalCeRoutes = (
  server: FastifyZodProvider,
  { versionTag, hide }: { versionTag: "V1" | "V4"; hide: boolean }
) => {
  const auth = verifyAuth([AuthMode.JWT]);

  server.route({
    method: "GET",
    url: "/projects/:projectId/policies",
    config: { rateLimit: readLimit },
    schema: { hide, operationId: `ceAvListApprovalPolicies${versionTag}`, params: ProjectParamSchema },
    onRequest: auth,
    handler: async (req) =>
      server.services.agentVaultCeApproval.listPolicies({ actor: req.actor, projectId: req.params.projectId })
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/policies",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvCreateApprovalPolicy${versionTag}`,
      params: ProjectParamSchema,
      body: CreatePolicyBodySchema
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.agentVaultCeApproval.createPolicy({
        actor: req.actor,
        projectId: req.params.projectId,
        ...req.body
      })
  });

  server.route({
    method: "PATCH",
    url: "/policies/:policyId",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvUpdateApprovalPolicy${versionTag}`,
      params: PolicyParamSchema,
      body: UpdatePolicyBodySchema
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.agentVaultCeApproval.updatePolicy({
        actor: req.actor,
        policyId: req.params.policyId,
        ...req.body
      })
  });

  server.route({
    method: "DELETE",
    url: "/policies/:policyId",
    config: { rateLimit: writeLimit },
    schema: { hide, operationId: `ceAvDeleteApprovalPolicy${versionTag}`, params: PolicyParamSchema },
    onRequest: auth,
    handler: async (req) =>
      server.services.agentVaultCeApproval.deletePolicy({ actor: req.actor, policyId: req.params.policyId })
  });
};

export const registerAgentVaultApprovalCeV1Router = async (server: FastifyZodProvider) => {
  registerAgentVaultApprovalCeRoutes(server, { versionTag: "V1", hide: false });
};

export const registerAgentVaultApprovalCeV4Router = async (server: FastifyZodProvider) => {
  registerAgentVaultApprovalCeRoutes(server, { versionTag: "V4", hide: true });
};
