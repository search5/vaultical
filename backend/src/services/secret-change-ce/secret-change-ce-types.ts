import { z } from "zod";

export const SecretChangeCePolicyConstraintsSchema = z.object({
  allowedSelfApprovals: z.boolean().default(false),
  enforceOnSecretImports: z.boolean().default(false)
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

export type TSecretChangeCeRequestData = Record<string, never>;

export enum SecretChangeCeOperation {
  Create = "create",
  Update = "update",
  Delete = "delete"
}

export type TSecretChangeCeCommit = {
  op: SecretChangeCeOperation;
  key: string;
  secretId?: string;
  secretVersion?: string;
  encryptedValue?: Buffer | null;
  encryptedComment?: Buffer | null;
  skipMultilineEncoding?: boolean | null;
  reminderNote?: string | null;
  reminderRepeatDays?: number | null;
  metadata?: unknown;
  secretMetadata?: unknown;
  internalMetadata?: unknown;
  tagIds?: string[];
};

export enum InternalMetadataType {
  MoveSecret = "move-secret"
}

export type TInternalMetadata = {
  type: InternalMetadataType.MoveSecret;
  payload: { source: { secretPath: string; environment: string } };
};
