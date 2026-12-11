import { TDbClient } from "@app/db";
import { DatabaseError } from "@app/lib/errors";

export type TScimTokenAlertDALFactory = ReturnType<typeof scimTokenAlertDALFactory>;

export type TScimTokenRef = {
  id: string;
  description: string;
  tokenPrefix: string;
  expiresAt: Date;
};

export type TFindExpiringScimTokensInput = {
  orgId: string;
  alertBeforeInterval: string;
  leadInterval: string;
  asOf: Date;
};

export const scimTokenAlertDALFactory = (db: TDbClient) => {
  const findExpiringTokens = async ({
    orgId,
    alertBeforeInterval,
    leadInterval,
    asOf
  }: TFindExpiringScimTokensInput): Promise<TScimTokenRef[]> => {
    try {
      return (await db
        .replicaNode()("ce_scim_tokens")
        .where({ orgId })
        .whereNotNull("expiresAt")
        .whereRaw(`"expiresAt" > ?::timestamptz`, [asOf])
        .whereRaw(`"expiresAt" <= ?::timestamptz + ?::interval + ?::interval`, [
          asOf,
          alertBeforeInterval,
          leadInterval
        ])
        .select("id", "description", "tokenPrefix", "expiresAt")
        .orderBy("expiresAt", "asc")) as TScimTokenRef[];
    } catch (error) {
      throw new DatabaseError({ error, name: "ScimTokenAlert: findExpiringTokens" });
    }
  };

  return { findExpiringTokens };
};
