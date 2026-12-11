import { describe, expect, it } from "vitest";

import { isGroupSyncDue, planGroupMembershipChanges } from "./ldap-sso-ce-sync-fns";

const groups = [
  { id: "g1", slug: "engineers", name: "Engineers" },
  { id: "g2", slug: "platform", name: "Platform Team" },
  { id: "g3", slug: "ops", name: "Ops" }
];

describe("planGroupMembershipChanges", () => {
  it("adds groups the directory lists, matching slug or name case-insensitively", () => {
    const plan = planGroupMembershipChanges({
      directoryGroupNames: ["ENGINEERS", "platform team"],
      orgGroups: groups,
      currentGroupIds: [],
      prune: true
    });
    expect(plan.toAdd.sort()).toEqual(["g1", "g2"]);
    expect(plan.toRemove).toEqual([]);
  });

  it("removes memberships the directory no longer lists only when pruning is on", () => {
    const base = { directoryGroupNames: ["engineers"], orgGroups: groups, currentGroupIds: ["g1", "g3"] };
    expect(planGroupMembershipChanges({ ...base, prune: true })).toEqual({ toAdd: [], toRemove: ["g3"] });
    expect(planGroupMembershipChanges({ ...base, prune: false })).toEqual({ toAdd: [], toRemove: [] });
  });

  it("ignores memberships in groups outside the organization", () => {
    expect(
      planGroupMembershipChanges({
        directoryGroupNames: [],
        orgGroups: groups,
        currentGroupIds: ["foreign"],
        prune: true
      })
    ).toEqual({ toAdd: [], toRemove: [] });
  });

  it("revokes everything for a user the directory no longer has", () => {
    expect(
      planGroupMembershipChanges({
        directoryGroupNames: [],
        orgGroups: groups,
        currentGroupIds: ["g1", "g2"],
        prune: true
      }).toRemove.sort()
    ).toEqual(["g1", "g2"]);
  });
});

describe("isGroupSyncDue", () => {
  const now = new Date("2026-12-11T12:00:00Z");
  it("is due when never synced", () => {
    expect(isGroupSyncDue({ lastGroupSyncAt: null, syncIntervalMinutes: 60, now })).toBe(true);
  });
  it("is due once the interval has elapsed and not before", () => {
    expect(isGroupSyncDue({ lastGroupSyncAt: new Date("2026-12-11T10:59:00Z"), syncIntervalMinutes: 60, now })).toBe(
      true
    );
    expect(isGroupSyncDue({ lastGroupSyncAt: new Date("2026-12-11T11:30:00Z"), syncIntervalMinutes: 60, now })).toBe(
      false
    );
  });
});
