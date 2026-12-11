export type TGroupMembershipPlanInput = {
  directoryGroupNames: string[];
  orgGroups: { id: string; slug: string; name: string }[];
  currentGroupIds: string[];
  prune: boolean;
};

export const planGroupMembershipChanges = ({
  directoryGroupNames,
  orgGroups,
  currentGroupIds,
  prune
}: TGroupMembershipPlanInput): { toAdd: string[]; toRemove: string[] } => {
  const wanted = new Set(directoryGroupNames.map((name) => name.trim().toLowerCase()).filter(Boolean));
  const targetIds = new Set(
    orgGroups
      .filter((group) => wanted.has(group.slug.toLowerCase()) || wanted.has(group.name.toLowerCase()))
      .map((g) => g.id)
  );
  const orgGroupIds = new Set(orgGroups.map((group) => group.id));
  const current = new Set(currentGroupIds.filter((id) => orgGroupIds.has(id)));

  return {
    toAdd: [...targetIds].filter((id) => !current.has(id)),
    toRemove: prune ? [...current].filter((id) => !targetIds.has(id)) : []
  };
};

export const isGroupSyncDue = ({
  lastGroupSyncAt,
  syncIntervalMinutes,
  now
}: {
  lastGroupSyncAt: Date | null;
  syncIntervalMinutes: number;
  now: Date;
}): boolean => {
  if (!lastGroupSyncAt) return true;
  return now.getTime() - new Date(lastGroupSyncAt).getTime() >= syncIntervalMinutes * 60_000;
};
