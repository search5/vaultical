import { z } from "zod";

import { AuthMode } from "@app/lib/auth/actor-types";
import { readLimit, writeLimit } from "@app/server/config/rateLimiter";
import { verifyAuth } from "@app/server/plugins/auth/verify-auth";
import { BaseCreateApprovalPolicySchema, BaseUpdateApprovalPolicySchema } from "@app/services/approval-policy/approval-policy-schemas";
import { SecretAccessPolicyConstraintsSchema } from "@app/services/approval-policy/secret-access/secret-access-policy-schemas";

const ProjectIdParamSchema = z.object({ projectId: z.string().uuid() });
const PolicyIdParamSchema = z.object({ policyId: z.string().uuid() });

const EnvironmentsSchema = z.string().trim().min(1).max(64).array().min(1).max(50);
const SecretPathSchema = z.string().trim().min(1).max(256);

const CreatePolicyBodySchema = BaseCreateApprovalPolicySchema.pick({
  name: true,
  steps: true,
  enforcementLevel: true,
  bypassers: true
}).extend({
  environments: EnvironmentsSchema,
  secretPath: SecretPathSchema.default("/"),
  constraints: SecretAccessPolicyConstraintsSchema
});

const UpdatePolicyBodySchema = BaseUpdateApprovalPolicySchema.pick({
  name: true,
  steps: true,
  enforcementLevel: true,
  bypassers: true
}).extend({
  environments: EnvironmentsSchema.optional(),
  secretPath: SecretPathSchema.optional(),
  constraints: SecretAccessPolicyConstraintsSchema.optional()
});

const CreateRequestBodySchema = z.object({
  environment: z.string().trim().min(1).max(64),
  secretPath: SecretPathSchema,
  permissions: z.record(z.unknown()).array().min(1).max(100),
  isTemporary: z.boolean(),
  temporaryRange: z.string().trim().min(2).max(16).nullable().optional(),
  justification: z.string().trim().max(1024).optional()
});

const registerSecretAccessCeRoutes = (
  server: FastifyZodProvider,
  { authModes, versionTag, hide }: { authModes: AuthMode[]; versionTag: "V1" | "V4"; hide: boolean }
) => {
  const auth = verifyAuth(authModes);

  server.route({
    method: "GET",
    url: "/projects/:projectId/policies",
    config: { rateLimit: readLimit },
    schema: { hide, operationId: `ceListSecretAccessPolicies${versionTag}`, params: ProjectIdParamSchema },
    onRequest: auth,
    handler: async (req) => server.services.secretAccessCe.listPolicies({ actor: req.actor, projectId: req.params.projectId })
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/policies",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceCreateSecretAccessPolicy${versionTag}`,
      params: ProjectIdParamSchema,
      body: CreatePolicyBodySchema
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.secretAccessCe.createPolicy({ actor: req.actor, projectId: req.params.projectId, ...req.body })
  });

  server.route({
    method: "PATCH",
    url: "/policies/:policyId",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceUpdateSecretAccessPolicy${versionTag}`,
      params: PolicyIdParamSchema,
      body: UpdatePolicyBodySchema
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.secretAccessCe.updatePolicy({ actor: req.actor, policyId: req.params.policyId, ...req.body })
  });

  server.route({
    method: "DELETE",
    url: "/policies/:policyId",
    config: { rateLimit: writeLimit },
    schema: { hide, operationId: `ceDeleteSecretAccessPolicy${versionTag}`, params: PolicyIdParamSchema },
    onRequest: auth,
    handler: async (req) =>
      server.services.secretAccessCe.deletePolicy({ actor: req.actor, policyId: req.params.policyId })
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/requests",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceCreateSecretAccessRequest${versionTag}`,
      params: ProjectIdParamSchema,
      body: CreateRequestBodySchema
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.secretAccessCe.createRequest({ actor: req.actor, projectId: req.params.projectId, ...req.body })
  });
};

export const registerSecretAccessCeV1Router = async (server: FastifyZodProvider) => {
  registerSecretAccessCeRoutes(server, { authModes: [AuthMode.JWT], versionTag: "V1", hide: false });
};

export const registerSecretAccessCeV4Router = async (server: FastifyZodProvider) => {
  registerSecretAccessCeRoutes(server, { authModes: [AuthMode.JWT], versionTag: "V4", hide: true });
};
