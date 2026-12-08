import { BadRequestError } from "@app/lib/errors";

export type TSecretVersionSnapshot = {
  version: number;
  key: string;
  value: string;
  comment: string;
  skipMultilineEncoding: boolean;
  tags: string[];
  isRedacted: boolean;
  secretValueHidden: boolean;
  createdAt: Date;
};

export type TSecretVersionDiffSide = Omit<TSecretVersionSnapshot, "value"> & {
  value: string | null;
};

export type TSecretVersionDiffResult = {
  secretId: string;
  fromVersion: number;
  toVersion: number;
  keyChanged: boolean;
  valueChanged: boolean;
  commentChanged: boolean;
  skipMultilineEncodingChanged: boolean;
  tagsChanged: boolean;
  from: TSecretVersionDiffSide;
  to: TSecretVersionDiffSide;
  addedTags: string[];
  removedTags: string[];
};

export type TSecretVersionRollbackPayload = {
  secretKey: string;
  secretValue: string;
  secretComment: string;
  skipMultilineEncoding: boolean;
  tags: string[];
  restoredFromVersion: number;
};

const normalizeTags = (tags: string[]) => Array.from(new Set(tags)).sort();

const sanitizeSnapshot = (snapshot: TSecretVersionSnapshot): TSecretVersionDiffSide => ({
  ...snapshot,
  tags: normalizeTags(snapshot.tags),
  value: snapshot.isRedacted || snapshot.secretValueHidden ? null : snapshot.value
});

export const computeSecretVersionDiff = ({
  secretId,
  from,
  to
}: {
  secretId: string;
  from: TSecretVersionSnapshot;
  to: TSecretVersionSnapshot;
}): TSecretVersionDiffResult => {
  if (from.version === to.version) {
    throw new BadRequestError({
      message: `Cannot compare version ${from.version} with itself. Choose two different versions.`
    });
  }

  const fromTags = normalizeTags(from.tags);
  const toTags = normalizeTags(to.tags);
  const fromTagSet = new Set(fromTags);
  const toTagSet = new Set(toTags);

  const addedTags = toTags.filter((tag) => !fromTagSet.has(tag));
  const removedTags = fromTags.filter((tag) => !toTagSet.has(tag));

  const valueChanged = from.isRedacted !== to.isRedacted || (!from.isRedacted && from.value !== to.value);

  return {
    secretId,
    fromVersion: from.version,
    toVersion: to.version,
    keyChanged: from.key !== to.key,
    valueChanged,
    commentChanged: from.comment !== to.comment,
    skipMultilineEncodingChanged: from.skipMultilineEncoding !== to.skipMultilineEncoding,
    tagsChanged: addedTags.length > 0 || removedTags.length > 0,
    from: sanitizeSnapshot(from),
    to: sanitizeSnapshot(to),
    addedTags,
    removedTags
  };
};

export const validateSecretVersionRollback = ({
  currentVersion,
  target,
  allowRedacted
}: {
  currentVersion: number;
  target: TSecretVersionSnapshot;
  allowRedacted: boolean;
}): TSecretVersionRollbackPayload => {
  if (target.version === currentVersion) {
    throw new BadRequestError({
      message: `Version ${target.version} is already the current version of this secret.`
    });
  }

  if (target.isRedacted && !allowRedacted) {
    throw new BadRequestError({
      message: `Version ${target.version} has been redacted. Set allowRedacted to true to restore it with an empty value.`
    });
  }

  return {
    secretKey: target.key,
    secretValue: target.isRedacted ? "" : target.value,
    secretComment: target.comment,
    skipMultilineEncoding: target.skipMultilineEncoding,
    tags: target.tags,
    restoredFromVersion: target.version
  };
};

export type TSecretVersionRetentionPolicy = {
  maxVersions: number | null;
  retentionDays: number | null;
};

export type TSecretVersionPruneEntry = {
  id: string;
  version: number;
  createdAt: Date;
};

const MS_PER_DAY = 24 * 60 * 60 * 1000;

export const selectVersionsToPrune = ({
  versions,
  policy,
  now = new Date()
}: {
  versions: TSecretVersionPruneEntry[];
  policy: TSecretVersionRetentionPolicy;
  now?: Date;
}): string[] => {
  if (policy.maxVersions !== null && (!Number.isInteger(policy.maxVersions) || policy.maxVersions < 1)) {
    throw new BadRequestError({ message: "maxVersions must be a positive integer or null." });
  }

  if (policy.retentionDays !== null && (!Number.isInteger(policy.retentionDays) || policy.retentionDays < 1)) {
    throw new BadRequestError({ message: "retentionDays must be a positive integer or null." });
  }

  if (versions.length <= 1 || (policy.maxVersions === null && policy.retentionDays === null)) {
    return [];
  }

  const descending = [...versions].sort((a, b) => b.version - a.version);
  const latestVersionId = descending[0].id;
  const cutoffMs = policy.retentionDays !== null ? now.getTime() - policy.retentionDays * MS_PER_DAY : null;

  const toPrune = new Set<string>();

  if (policy.maxVersions !== null && descending.length > policy.maxVersions) {
    for (const entry of descending.slice(policy.maxVersions)) {
      if (entry.id !== latestVersionId) {
        toPrune.add(entry.id);
      }
    }
  }

  if (cutoffMs !== null) {
    for (const entry of descending) {
      if (entry.id !== latestVersionId && entry.createdAt.getTime() < cutoffMs) {
        toPrune.add(entry.id);
      }
    }
  }

  return [...versions]
    .sort((a, b) => a.version - b.version)
    .filter((entry) => toPrune.has(entry.id))
    .map((entry) => entry.id);
};
