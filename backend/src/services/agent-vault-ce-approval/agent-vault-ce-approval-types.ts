import { z } from "zod";

export const AvCeApprovalConditionsSchema = z.object({
  hookId: z.string().uuid()
});

export const AvCeApprovalConstraintsSchema = z.object({
  allowedSelfApprovals: z.boolean().default(false),
  grantTtlMinutes: z.number().int().min(1).max(1440).default(30)
});

export const AvCeApprovalRequestDataSchema = z.object({
  hookId: z.string().uuid(),
  credentialId: z.string().uuid(),
  method: z.string().min(1).max(16),
  target: z.string().min(1).max(2048),
  fingerprint: z.string().length(64),
  sessionId: z.string().uuid()
});

export type TAvCeApprovalConditions = z.infer<typeof AvCeApprovalConditionsSchema>;
export type TAvCeApprovalConstraints = z.infer<typeof AvCeApprovalConstraintsSchema>;
export type TAvCeApprovalRequestData = z.infer<typeof AvCeApprovalRequestDataSchema>;
export type TAvCeApprovalPolicyInputs = { hookId: string };
