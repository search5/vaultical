import { z } from "zod";

export const PamCeAccessConditionsSchema = z.object({
  targetType: z.enum(["account", "resource"]),
  targetId: z.string().uuid()
});

export const PamCeAccessConstraintsSchema = z.object({
  allowedSelfApprovals: z.boolean().default(false),
  maxTtlMinutes: z.number().int().min(1).max(10080).nullable().default(null)
});

export const PamCeAccessRequestDataSchema = z.object({
  accountId: z.string().uuid(),
  ttlMinutes: z.number().int().min(1).max(10080)
});

export type TPamCeAccessConditions = z.infer<typeof PamCeAccessConditionsSchema>;
export type TPamCeAccessPolicyConstraints = z.infer<typeof PamCeAccessConstraintsSchema>;
export type TPamCeAccessRequestData = z.infer<typeof PamCeAccessRequestDataSchema>;
export type TPamCeAccessPolicyInputs = { accountId: string; resourceId: string };
