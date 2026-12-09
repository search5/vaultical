import { BadRequestError } from "@app/lib/errors";

export type TPitrChangeType =
  | "create"
  | "update"
  | "delete"
  | "folder_create"
  | "folder_rename"
  | "folder_delete";

export type TPitrSnapshotPayload = {
  key: string;
  value: string;
  comment: string;
  isRedacted: boolean;
  tags: string[];
};

export type TPitrCommitChangeInput = {
  secretKey: string;
  secretType?: string;
  changeType: TPitrChangeType;
  secretVersionId?: string | null;
  previousVersionId?: string | null;
  snapshot?: TPitrSnapshotPayload | null;
};

export type TPitrRollbackOperation =
  | { action: "delete"; secretKey: string }
  | { action: "upsert"; secretKey: string; value: string; comment: string; tags: string[] };

export const filterPitrEligibleChanges = <T extends { secretType?: string }>(changes: T[]): T[] =>
  changes.filter((c) => c.secretType !== "personal");

export const selectPitrCommitsToPrune = ({
  commits,
  maxPitrCommits,
  pitrRetentionDays,
  now = new Date()
}: {
  commits: Array<{ id: string; commitNumber: number; createdAt: Date }>;
  maxPitrCommits: number | null;
  pitrRetentionDays: number | null;
  now?: Date;
}): string[] => {
  if (commits.length <= 1) return [];
  if (maxPitrCommits !== null && (!Number.isInteger(maxPitrCommits) || maxPitrCommits < 1)) {
    throw new BadRequestError({ message: "maxPitrCommits must be a positive integer or null." });
  }
  if (pitrRetentionDays !== null && (!Number.isInteger(pitrRetentionDays) || pitrRetentionDays < 1)) {
    throw new BadRequestError({ message: "pitrRetentionDays must be a positive integer or null." });
  }

  const sortedDesc = [...commits].sort((a, b) => b.commitNumber - a.commitNumber);
  const protectedId = sortedDesc[0].id;
  const toPrune = new Set<string>();

  if (maxPitrCommits !== null && sortedDesc.length > maxPitrCommits) {
    for (const c of sortedDesc.slice(maxPitrCommits)) {
      if (c.id !== protectedId) toPrune.add(c.id);
    }
  }

  if (pitrRetentionDays !== null) {
    const cutoffMs = now.getTime() - pitrRetentionDays * 86_400_000;
    for (const c of sortedDesc) {
      if (c.id !== protectedId && new Date(c.createdAt).getTime() < cutoffMs) {
        toPrune.add(c.id);
      }
    }
  }

  return commits.filter((c) => toPrune.has(c.id)).map((c) => c.id);
};

export const buildPitrRollbackPlan = ({
  mode,
  changes,
  skipRedacted = false
}: {
  mode: "to_commit" | "revert_commit";
  changes: Array<{
    secretKey: string;
    changeType: TPitrChangeType;
    snapshot: TPitrSnapshotPayload | null;
  }>;
  skipRedacted?: boolean;
}): { operations: TPitrRollbackOperation[]; skippedKeys: string[] } => {
  const operations: TPitrRollbackOperation[] = [];
  const skippedKeys: string[] = [];

  for (const ch of changes) {
    if (
      ch.changeType === "folder_create" ||
      ch.changeType === "folder_rename" ||
      ch.changeType === "folder_delete"
    ) {
      continue;
    }

    if (mode === "to_commit") {
      if (ch.changeType === "delete") {
        operations.push({ action: "delete", secretKey: ch.secretKey });
        continue;
      }
      if (!ch.snapshot || ch.snapshot.isRedacted) {
        if (!skipRedacted) {
          throw new BadRequestError({
            message: `PITR rollback blocked: secret '${ch.secretKey}' snapshot is redacted. Set skipRedacted to true to skip redacted secrets.`
          });
        }
        skippedKeys.push(ch.secretKey);
        continue;
      }
      operations.push({
        action: "upsert",
        secretKey: ch.secretKey,
        value: ch.snapshot.value,
        comment: ch.snapshot.comment,
        tags: ch.snapshot.tags
      });
    } else {
      if (ch.changeType === "create") {
        operations.push({ action: "delete", secretKey: ch.secretKey });
        continue;
      }
      if (!ch.snapshot || ch.snapshot.isRedacted) {
        if (!skipRedacted) {
          throw new BadRequestError({
            message: `PITR revert blocked: secret '${ch.secretKey}' snapshot is redacted. Set skipRedacted to true to skip redacted secrets.`
          });
        }
        skippedKeys.push(ch.secretKey);
        continue;
      }
      operations.push({
        action: "upsert",
        secretKey: ch.secretKey,
        value: ch.snapshot.value,
        comment: ch.snapshot.comment,
        tags: ch.snapshot.tags
      });
    }
  }

  return { operations, skippedKeys };
};
