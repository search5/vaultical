import { ActorType } from "@app/lib/auth/actor-types";

// The shape the secret write endpoints return as `approval`; the request is open until someone merges or closes it.
export const buildSecretChangeApprovalResponse = ({
  id,
  slug,
  policyId,
  folderId,
  actorType,
  actorId,
  commitMessage,
  commits,
  commitIds = []
}: {
  id: string;
  slug: string;
  policyId: string;
  folderId: string;
  actorType: ActorType;
  actorId: string;
  commitMessage?: string | null;
  commits: { op: string; key: string }[];
  commitIds?: string[];
}) => {
  const now = new Date();
  return {
    id,
    slug,
    policyId,
    folderId,
    hasMerged: false,
    status: "open",
    conflicts: null,
    isReplicated: null,
    committerUserId: actorType === ActorType.USER ? actorId : null,
    committerIdentityId: actorType === ActorType.IDENTITY ? actorId : null,
    statusChangedByUserId: null,
    bypassReason: null,
    commitMessage: commitMessage ?? null,
    createdAt: now,
    updatedAt: now,
    commits: commits.map(({ op, key }, index) => ({ id: commitIds[index], op, key }))
  };
};
