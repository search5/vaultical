import { z } from "zod";

import {
  BaseApprovalPolicySchema,
  BaseApprovalRequestGrantSchema,
  BaseApprovalRequestSchema,
  BaseCreateApprovalPolicySchema,
  BaseUpdateApprovalPolicySchema
} from "@app/services/approval-policy/approval-policy-schemas";

import {
  AvCeApprovalConditionsSchema,
  AvCeApprovalConstraintsSchema,
  AvCeApprovalRequestDataSchema
} from "./agent-vault-ce-approval-types";

export const AvCeApprovalPolicySchema = BaseApprovalPolicySchema.extend({
  conditions: z.object({ version: z.literal(1), conditions: AvCeApprovalConditionsSchema }),
  constraints: z.object({ version: z.literal(1), constraints: AvCeApprovalConstraintsSchema })
});

export const AvCeApprovalRequestSchema = BaseApprovalRequestSchema.extend({
  requestData: z.object({ version: z.literal(1), requestData: AvCeApprovalRequestDataSchema })
});

export const AvCeApprovalGrantSchema = BaseApprovalRequestGrantSchema.extend({
  attributes: z.object({ fingerprint: z.string() })
});

export const CreateAvCeApprovalPolicySchema = BaseCreateApprovalPolicySchema.extend({
  conditions: AvCeApprovalConditionsSchema,
  constraints: AvCeApprovalConstraintsSchema
});

export const UpdateAvCeApprovalPolicySchema = BaseUpdateApprovalPolicySchema.extend({
  constraints: AvCeApprovalConstraintsSchema.optional()
});

export const AvCeApprovalPolicyInputsSchema = z.object({ hookId: z.string().uuid() });
