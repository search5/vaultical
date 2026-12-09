import { Knex } from "knex";

import { TDbClient } from "@app/db";
import { DatabaseError } from "@app/lib/errors";

import { TPitrChangeType } from "./secret-pitr-ce-fns";

export const CE_PITR_COMMITS_TABLE = "ce_pitr_commits";
export const CE_PITR_COMMIT_CHANGES_TABLE = "ce_pitr_commit_changes";

export type TCePitrCommitRow = {
  id: string;
  projectId: string;
  envSlug: string;
  folderId: string;
  secretPath: string;
  commitNumber: number;
  actorType: string;
  actorId: string;
  message: string;
  changesCount: number;
  createdAt: Date;
};

export type TCePitrCommitChangeRow = {
  id: string;
  commitId: string;
  secretKey: string;
  changeType: TPitrChangeType;
  secretVersionId: string | null;
  previousVersionId: string | null;
  encryptedSnapshot: Buffer | null;
  createdAt: Date;
};

export type TSecretPitrCeDALFactory = ReturnType<typeof secretPitrCeDALFactory>;

const normalizeCommit = (row: TCePitrCommitRow): TCePitrCommitRow => ({
  ...row,
  commitNumber: Number(row.commitNumber)
});

export const secretPitrCeDALFactory = (db: TDbClient) => {
  const createCommitWithChanges = async (
    commit: {
      projectId: string;
      envSlug: string;
      folderId: string;
      secretPath: string;
      actorType: string;
      actorId: string;
      message: string;
    },
    changes: Array<{
      secretKey: string;
      changeType: TPitrChangeType;
      secretVersionId?: string | null;
      previousVersionId?: string | null;
      encryptedSnapshot?: Buffer | null;
    }>,
    tx?: Knex
  ): Promise<TCePitrCommitRow> => {
    const run = async (trx: Knex) => {
      const latest = (await trx(CE_PITR_COMMITS_TABLE)
        .where({
          projectId: commit.projectId,
          envSlug: commit.envSlug,
          folderId: commit.folderId
        })
        .max("commitNumber as maxNum")
        .first()) as { maxNum?: string | number | null } | undefined;

      const nextNum = (Number(latest?.maxNum ?? 0) || 0) + 1;
      const [inserted] = await trx<TCePitrCommitRow>(CE_PITR_COMMITS_TABLE)
        .insert({
          projectId: commit.projectId,
          envSlug: commit.envSlug,
          folderId: commit.folderId,
          secretPath: commit.secretPath,
          commitNumber: nextNum,
          actorType: commit.actorType,
          actorId: commit.actorId,
          message: commit.message,
          changesCount: changes.length
        })
        .returning("*");

      if (changes.length > 0) {
        await trx(CE_PITR_COMMIT_CHANGES_TABLE).insert(
          changes.map((c) => ({
            commitId: inserted.id,
            secretKey: c.secretKey,
            changeType: c.changeType,
            secretVersionId: c.secretVersionId ?? null,
            previousVersionId: c.previousVersionId ?? null,
            encryptedSnapshot: c.encryptedSnapshot ?? null
          }))
        );
      }

      return normalizeCommit(inserted);
    };

    try {
      return tx ? await run(tx) : await db.transaction(run);
    } catch (error) {
      throw new DatabaseError({ error, name: "CePitrCreateCommit" });
    }
  };

  const listCommits = async ({
    projectId,
    envSlug,
    secretPath,
    limit = 25,
    offset = 0
  }: {
    projectId: string;
    envSlug: string;
    secretPath: string;
    limit?: number;
    offset?: number;
  }): Promise<{ commits: TCePitrCommitRow[]; totalCount: number }> => {
    try {
      const base = db.replicaNode()<TCePitrCommitRow>(CE_PITR_COMMITS_TABLE).where({
        projectId,
        envSlug,
        secretPath
      });
      const [rows, countRow] = await Promise.all([
        base.clone().orderBy("commitNumber", "desc").limit(limit).offset(offset),
        base.clone().count<{ count: string }>("id as count").first()
      ]);
      return {
        commits: rows.map(normalizeCommit),
        totalCount: Number.parseInt(String(countRow?.count ?? "0"), 10) || 0
      };
    } catch (error) {
      throw new DatabaseError({ error, name: "CePitrListCommits" });
    }
  };

  const findCommitById = async (
    projectId: string,
    commitId: string
  ): Promise<TCePitrCommitRow | null> => {
    try {
      const row = await db.replicaNode()<TCePitrCommitRow>(CE_PITR_COMMITS_TABLE)
        .where({ projectId, id: commitId })
        .first();
      return row ? normalizeCommit(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePitrFindCommitById" });
    }
  };

  const listChangesByCommitId = async (commitId: string): Promise<TCePitrCommitChangeRow[]> => {
    try {
      return await db.replicaNode()<TCePitrCommitChangeRow>(CE_PITR_COMMIT_CHANGES_TABLE)
        .where({ commitId })
        .orderBy("createdAt", "asc");
    } catch (error) {
      throw new DatabaseError({ error, name: "CePitrListChangesByCommitId" });
    }
  };

  const listCommitsByProjectId = async (projectId: string): Promise<TCePitrCommitRow[]> => {
    try {
      const rows = await db.replicaNode()<TCePitrCommitRow>(CE_PITR_COMMITS_TABLE)
        .where({ projectId })
        .orderBy("commitNumber", "desc")
        .limit(2000);
      return rows.map(normalizeCommit);
    } catch (error) {
      throw new DatabaseError({ error, name: "CePitrListCommitsByProjectId" });
    }
  };

  const deleteCommitsByIds = async (ids: string[]): Promise<number> => {
    if (ids.length === 0) return 0;
    try {
      return await db(CE_PITR_COMMITS_TABLE).whereIn("id", ids).del();
    } catch (error) {
      throw new DatabaseError({ error, name: "CePitrDeleteCommits" });
    }
  };

  return {
    createCommitWithChanges,
    listCommits,
    findCommitById,
    listChangesByCommitId,
    listCommitsByProjectId,
    deleteCommitsByIds
  };
};
