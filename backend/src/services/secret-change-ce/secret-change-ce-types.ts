import { z } from "zod";

export const SecretChangeCePolicyConstraintsSchema = z.object({
  allowedSelfApprovals: z.boolean().default(false),
  enforceOnSecretImports: z.boolean().default(false),
  bypassForMachineIdentities: z.boolean().default(false)
});

export type TSecretChangeCePolicyConstraints = z.infer<typeof SecretChangeCePolicyConstraintsSchema>;

export type TSecretChangeCePolicy = {
  id: string;
  name: string;
  projectId: string;
  envId: string;
  secretPath: string;
  createdAt: Date;
  enforcementLevel: string;
  allowedSelfApprovals: boolean;
  enforceOnSecretImports: boolean;
  bypassForMachineIdentities: boolean;
};
