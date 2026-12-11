import { z } from "zod";

import { EventType } from "@app/domains/platform/audit-log/ce/module";
import { AuthMode } from "@app/lib/auth/actor-types";
import { readLimit, writeLimit } from "@app/server/config/rateLimiter";
import { verifyAuth } from "@app/server/plugins/auth/verify-auth";
import {
  BaseCreateApprovalPolicySchema,
  BaseUpdateApprovalPolicySchema
} from "@app/services/approval-policy/approval-policy-schemas";
import { SecretChangeCePolicyConstraintsSchema } from "@app/services/secret-change-ce/secret-change-ce-types";

const ProjectIdParamSchema = z.object({ projectId: z.string().uuid() });
const PolicyIdParamSchema = z.object({ policyId: z.string().uuid() });
const RequestIdParamSchema = z.object({ requestId: z.string().uuid() });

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
  constraints: SecretChangeCePolicyConstraintsSchema
});

const UpdatePolicyBodySchema = BaseUpdateApprovalPolicySchema.pick({
  name: true,
  steps: true,
  enforcementLevel: true,
  bypassers: true
}).extend({
  environments: EnvironmentsSchema.optional(),
  secretPath: SecretPathSchema.optional(),
  constraints: SecretChangeCePolicyConstraintsSchema.optional()
});

const registerSecretChangeCeRoutes = (
  server: FastifyZodProvider,
  { versionTag, hide }: { versionTag: "V1" | "V4"; hide: boolean }
) => {
  const auth = verifyAuth([AuthMode.JWT]);

  server.route({
    method: "GET",
    url: "/projects/:projectId/policies",
    config: { rateLimit: readLimit },
    schema: { hide, operationId: `ceListSecretChangePolicies${versionTag}`, params: ProjectIdParamSchema },
    onRequest: auth,
    handler: async (req) =>
      server.services.secretChangeCePolicyAdmin.listPolicies({ actor: req.actor, projectId: req.params.projectId })
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/policies",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceCreateSecretChangePolicy${versionTag}`,
      params: ProjectIdParamSchema,
      body: CreatePolicyBodySchema
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.secretChangeCePolicyAdmin.createPolicy({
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
      operationId: `ceUpdateSecretChangePolicy${versionTag}`,
      params: PolicyIdParamSchema,
      body: UpdatePolicyBodySchema
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.secretChangeCePolicyAdmin.updatePolicy({
        actor: req.actor,
        policyId: req.params.policyId,
        ...req.body
      })
  });

  server.route({
    method: "DELETE",
    url: "/policies/:policyId",
    config: { rateLimit: writeLimit },
    schema: { hide, operationId: `ceDeleteSecretChangePolicy${versionTag}`, params: PolicyIdParamSchema },
    onRequest: auth,
    handler: async (req) =>
      server.services.secretChangeCePolicyAdmin.deletePolicy({ actor: req.actor, policyId: req.params.policyId })
  });

  server.route({
    method: "GET",
    url: "/requests/:requestId",
    config: { rateLimit: readLimit },
    schema: { hide, operationId: `ceGetSecretChangeRequest${versionTag}`, params: RequestIdParamSchema },
    onRequest: auth,
    handler: async (req) =>
      server.services.secretChangeCeDetail.getDetail({ requestId: req.params.requestId, actor: req.actor })
  });

  server.route({
    method: "POST",
    url: "/requests/:requestId/merge",
    config: { rateLimit: writeLimit },
    schema: { hide, operationId: `ceMergeSecretChangeRequest${versionTag}`, params: RequestIdParamSchema },
    onRequest: auth,
    handler: async (req) => {
      const result = await server.services.secretChangeCeMerge.transaction((tx) =>
        server.services.secretChangeCeMerge.merge({ requestId: req.params.requestId, actor: req.actor }, tx)
      );
      await server.services.auditLogRecorderService.record(req.actor, {
        projectId: result.projectId,
        event: {
          type: EventType.SECRET_APPROVAL_MERGED,
          metadata: {
            mergedBy: req.actor.id,
            secretApprovalRequestId: req.params.requestId,
            secretApprovalRequestSlug: result.slug
          }
        }
      });
      return { secretChangeId: result.secretChangeId, folderId: result.folderId };
    }
  });
};

export const registerSecretChangeCeV1Router = async (server: FastifyZodProvider) => {
  registerSecretChangeCeRoutes(server, { versionTag: "V1", hide: false });
};

export const registerSecretChangeCeV4Router = async (server: FastifyZodProvider) => {
  registerSecretChangeCeRoutes(server, { versionTag: "V4", hide: true });
};
