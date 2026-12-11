import { z } from "zod";

import {
  BaseApprovalPolicySchema,
  BaseApprovalRequestGrantSchema,
  BaseApprovalRequestSchema,
  BaseCreateApprovalPolicySchema,
  BaseUpdateApprovalPolicySchema
} from "@app/services/approval-policy/approval-policy-schemas";

import {
  PamCeAccessConditionsSchema,
  PamCeAccessConstraintsSchema,
  PamCeAccessRequestDataSchema
} from "./pam-ce-approval-types";

export const PamCeAccessPolicySchema = BaseApprovalPolicySchema.extend({
  conditions: z.object({ version: z.literal(1), conditions: PamCeAccessConditionsSchema }),
  constraints: z.object({ version: z.literal(1), constraints: PamCeAccessConstraintsSchema })
});

export const PamCeAccessRequestSchema = BaseApprovalRequestSchema.extend({
  requestData: z.object({ version: z.literal(1), requestData: PamCeAccessRequestDataSchema })
});

export const PamCeAccessGrantSchema = BaseApprovalRequestGrantSchema.extend({
  attributes: z.object({ accountId: z.string().uuid() })
});

export const CreatePamCeAccessPolicySchema = BaseCreateApprovalPolicySchema.extend({
  conditions: PamCeAccessConditionsSchema,
  constraints: PamCeAccessConstraintsSchema
});

export const UpdatePamCeAccessPolicySchema = BaseUpdateApprovalPolicySchema.extend({
  constraints: PamCeAccessConstraintsSchema.optional()
});

export const PamCeAccessPolicyInputsSchema = z.object({
  accountId: z.string().uuid(),
  resourceId: z.string().uuid()
});
