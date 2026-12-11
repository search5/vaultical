import { z } from "zod";

import {
  BaseApprovalPolicySchema,
  BaseApprovalRequestGrantSchema,
  BaseApprovalRequestSchema,
  BaseCreateApprovalPolicySchema,
  BaseUpdateApprovalPolicySchema
} from "@app/services/approval-policy/approval-policy-schemas";

import { SecretChangeCePolicyConstraintsSchema } from "./secret-change-ce-types";

export const SecretChangeCePolicySchema = BaseApprovalPolicySchema.extend({
  conditions: z.object({ version: z.literal(1), conditions: z.object({}) }),
  constraints: z.object({ version: z.literal(1), constraints: SecretChangeCePolicyConstraintsSchema })
});

export const SecretChangeCeRequestSchema = BaseApprovalRequestSchema.extend({
  requestData: z.object({ version: z.literal(1), requestData: z.object({}) })
});

export const CreateSecretChangeCePolicySchema = BaseCreateApprovalPolicySchema.extend({
  conditions: z.object({}),
  constraints: SecretChangeCePolicyConstraintsSchema
});

export const UpdateSecretChangeCePolicySchema = BaseUpdateApprovalPolicySchema.extend({
  conditions: z.object({}).optional(),
  constraints: SecretChangeCePolicyConstraintsSchema.optional()
});

export const SecretChangeCeGrantSchema = BaseApprovalRequestGrantSchema.extend({ attributes: z.object({}) });
