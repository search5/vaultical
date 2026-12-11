import { z } from "zod";

import { EventType } from "@app/domains/platform/audit-log/ce/module";
import { AuthMode } from "@app/lib/auth/actor-types";
import { readLimit, writeLimit } from "@app/server/config/rateLimiter";
import { verifyAuth } from "@app/server/plugins/auth/verify-auth";
import {
  BaseCreateApprovalPolicySchema,
  BaseUpdateApprovalPolicySchema
} from "@app/services/approval-policy/approval-policy-schemas";
import {
  PamCeAccessConditionsSchema,
  PamCeAccessConstraintsSchema
} from "@app/services/pam-ce-approval/pam-ce-approval-types";

const PolicyIdParamSchema = z.object({ policyId: z.string().uuid() });

const CreatePolicyBodySchema = BaseCreateApprovalPolicySchema.pick({
  name: true,
  steps: true,
  enforcementLevel: true,
  bypassers: true
}).extend({
  targetType: PamCeAccessConditionsSchema.shape.targetType,
  targetId: PamCeAccessConditionsSchema.shape.targetId,
  constraints: PamCeAccessConstraintsSchema
});

const UpdatePolicyBodySchema = BaseUpdateApprovalPolicySchema.pick({
  name: true,
  steps: true,
  enforcementLevel: true,
  bypassers: true
}).extend({ constraints: PamCeAccessConstraintsSchema.optional() });

const CreateRequestBodySchema = z.object({
  accountId: z.string().uuid(),
  ttlMinutes: z.number().int().min(1).max(10080),
  justification: z.string().trim().max(1024).optional()
});

const registerPamApprovalCeRoutes = (
  server: FastifyZodProvider,
  { versionTag, hide }: { versionTag: "V1" | "V4"; hide: boolean }
) => {
  const auth = verifyAuth([AuthMode.JWT]);

  server.route({
    method: "GET",
    url: "/policies",
    config: { rateLimit: readLimit },
    schema: { hide, operationId: `cePamListApprovalPolicies${versionTag}` },
    onRequest: auth,
    handler: async (req) => server.services.pamCeApproval.listPolicies({ actor: req.actor })
  });

  server.route({
    method: "POST",
    url: "/policies",
    config: { rateLimit: writeLimit },
    schema: { hide, operationId: `cePamCreateApprovalPolicy${versionTag}`, body: CreatePolicyBodySchema },
    onRequest: auth,
    handler: async (req) => server.services.pamCeApproval.createPolicy({ actor: req.actor, ...req.body })
  });

  server.route({
    method: "PATCH",
    url: "/policies/:policyId",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamUpdateApprovalPolicy${versionTag}`,
      params: PolicyIdParamSchema,
      body: UpdatePolicyBodySchema
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.pamCeApproval.updatePolicy({ actor: req.actor, policyId: req.params.policyId, ...req.body })
  });

  server.route({
    method: "DELETE",
    url: "/policies/:policyId",
    config: { rateLimit: writeLimit },
    schema: { hide, operationId: `cePamDeleteApprovalPolicy${versionTag}`, params: PolicyIdParamSchema },
    onRequest: auth,
    handler: async (req) =>
      server.services.pamCeApproval.deletePolicy({ actor: req.actor, policyId: req.params.policyId })
  });

  server.route({
    method: "GET",
    url: "/requests",
    config: { rateLimit: readLimit },
    schema: { hide, operationId: `cePamListAccessRequests${versionTag}` },
    onRequest: auth,
    handler: async (req) => server.services.pamCeApproval.listRequests({ actor: req.actor })
  });

  server.route({
    method: "POST",
    url: "/requests",
    config: { rateLimit: writeLimit },
    schema: { hide, operationId: `cePamCreateAccessRequest${versionTag}`, body: CreateRequestBodySchema },
    onRequest: auth,
    handler: async (req) => {
      const { request, audit } = await server.services.pamCeApproval.createRequest({ actor: req.actor, ...req.body });
      await server.services.auditLogRecorderService.record(req.actor, {
        event: {
          type: EventType.PAM_ACCESS_REQUEST_CREATE,
          metadata: {
            requestId: request.id,
            accountId: audit.accountId,
            accountName: audit.accountName,
            requesterName: audit.requesterName,
            requesterEmail: audit.requesterEmail,
            duration: `${audit.ttlMinutes}m`,
            accessType: "session",
            reason: req.body.justification ?? undefined
          }
        }
      });
      return { request };
    }
  });
};

export const registerPamApprovalCeV1Router = async (server: FastifyZodProvider) => {
  registerPamApprovalCeRoutes(server, { versionTag: "V1", hide: false });
};

export const registerPamApprovalCeV4Router = async (server: FastifyZodProvider) => {
  registerPamApprovalCeRoutes(server, { versionTag: "V4", hide: true });
};
