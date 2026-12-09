import { Knex } from "knex";

import { TDbClient } from "@app/db";
import { TableName } from "@app/db/schemas";
import { DatabaseError } from "@app/lib/errors";

export const CE_SECRET_VERSION_RETENTION_TABLE = "ce_secret_version_retention_policies";

export type TSecretVersionRetentionPolicyRow = {
  projectId: string;
  maxVersions: number | null;
  retentionDays: number | null;
  maxPitrCommits: number | null;
  pitrRetentionDays: number | null;
  createdAt: Date;
  updatedAt: Date;
};

export type TSecretVersionRetentionDALFactory = ReturnType<typeof secretVersionRetentionDALFactory>;

export const secretVersionRetentionDALFactory = (db: TDbClient) => {
  const findByProjectId = async (projectId: string, tx?: Knex): Promise<TSecretVersionRetentionPolicyRow | null> => {
    try {
      const row = await (tx || db.replicaNode())<TSecretVersionRetentionPolicyRow>(CE_SECRET_VERSION_RETENTION_TABLE)
        .where({ projectId })
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "FindSecretVersionRetentionPolicy" });
    }
  };

  const upsert = async (
    {
      projectId,
      maxVersions,
      retentionDays,
      maxPitrCommits = null,
      pitrRetentionDays = null
    }: {
      projectId: string;
      maxVersions: number | null;
      retentionDays: number | null;
      maxPitrCommits?: number | null;
      pitrRetentionDays?: number | null;
    },
    tx?: Knex
  ): Promise<TSecretVersionRetentionPolicyRow> => {
    try {
      const now = new Date();
      const [row] = await (tx || db)<TSecretVersionRetentionPolicyRow>(CE_SECRET_VERSION_RETENTION_TABLE)
        .insert({
          projectId,
          maxVersions,
          retentionDays,
          maxPitrCommits,
          pitrRetentionDays,
          createdAt: now,
          updatedAt: now
        })
        .onConflict("projectId")
        .merge({
          maxVersions,
          retentionDays,
          maxPitrCommits,
          pitrRetentionDays,
          updatedAt: now
        })
        .returning("*");

      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "UpsertSecretVersionRetentionPolicy" });
    }
  };

  const findAllActivePolicies = async (tx?: Knex): Promise<TSecretVersionRetentionPolicyRow[]> => {
    try {
      return await (tx || db.replicaNode())<TSecretVersionRetentionPolicyRow>(CE_SECRET_VERSION_RETENTION_TABLE)
        .whereNotNull("maxVersions")
        .orWhereNotNull("retentionDays")
        .orWhereNotNull("maxPitrCommits")
        .orWhereNotNull("pitrRetentionDays")
        .select("*");
    } catch (error) {
      throw new DatabaseError({ error, name: "FindAllActiveSecretVersionRetentionPolicies" });
    }
  };

  const findSecretIdsByProjectId = async (projectId: string, tx?: Knex): Promise<string[]> => {
    try {
      const rows = await (tx || db.replicaNode())(TableName.SecretV2)
        .join(TableName.SecretFolder, `${TableName.SecretV2}.folderId`, `${TableName.SecretFolder}.id`)
        .join(TableName.Environment, `${TableName.SecretFolder}.envId`, `${TableName.Environment}.id`)
        .where(`${TableName.Environment}.projectId`, projectId)
        .select<{ id: string }[]>(`${TableName.SecretV2}.id`);

      return rows.map((row) => row.id);
    } catch (error) {
      throw new DatabaseError({ error, name: "FindSecretIdsByProjectId" });
    }
  };

  return {
    findByProjectId,
    upsert,
    findAllActivePolicies,
    findSecretIdsByProjectId
  };
};
