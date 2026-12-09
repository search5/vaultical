import { describe, expect, it } from "vitest";

import {
  buildPitrRollbackPlan,
  filterPitrEligibleChanges,
  selectPitrCommitsToPrune
} from "./secret-pitr-ce-fns";

describe("secret-pitr-ce-fns (Stage 1 PITR TDD)", () => {
  it("excludes SecretType.Personal changes from PITR commit recording", () => {
    const eligible = filterPitrEligibleChanges([
      { secretKey: "DB_URL", secretType: "shared", changeType: "update" },
      { secretKey: "MY_LOCAL_KEY", secretType: "personal", changeType: "create" }
    ]);
    expect(eligible).toHaveLength(1);
    expect(eligible[0].secretKey).toBe("DB_URL");
  });

  it("prunes commits exceeding maxPitrCommits and pitrRetentionDays while always protecting latest commit", () => {
    const now = new Date("2026-12-10T00:00:00Z");
    const commits = [
      { id: "c1", commitNumber: 1, createdAt: new Date("2026-10-01T00:00:00Z") },
      { id: "c2", commitNumber: 2, createdAt: new Date("2026-11-01T00:00:00Z") },
      { id: "c3", commitNumber: 3, createdAt: new Date("2026-11-05T00:00:00Z") }
    ];
    const ids = selectPitrCommitsToPrune({
      commits,
      maxPitrCommits: 2,
      pitrRetentionDays: 10,
      now
    });
    expect(ids).toEqual(["c1", "c2"]);
    expect(ids).not.toContain("c3");
  });

  it("throws BadRequestError on redacted snapshot unless skipRedacted is true", () => {
    const changes = [
      {
        secretKey: "API_KEY",
        changeType: "update" as const,
        snapshot: { key: "API_KEY", value: "", comment: "", isRedacted: true, tags: [] }
      },
      {
        secretKey: "SAFE_KEY",
        changeType: "update" as const,
        snapshot: { key: "SAFE_KEY", value: "v1", comment: "ok", isRedacted: false, tags: [] }
      }
    ];

    expect(() =>
      buildPitrRollbackPlan({ mode: "to_commit", changes, skipRedacted: false })
    ).toThrow(/redacted/i);

    const plan = buildPitrRollbackPlan({ mode: "to_commit", changes, skipRedacted: true });
    expect(plan.operations).toHaveLength(1);
    expect(plan.operations[0].secretKey).toBe("SAFE_KEY");
    expect(plan.skippedKeys).toEqual(["API_KEY"]);
  });

  it("inverts change types when mode is revert_commit", () => {
    const plan = buildPitrRollbackPlan({
      mode: "revert_commit",
      changes: [
        {
          secretKey: "NEW_KEY",
          changeType: "create",
          snapshot: { key: "NEW_KEY", value: "abc", comment: "", isRedacted: false, tags: [] }
        },
        {
          secretKey: "DEL_KEY",
          changeType: "delete",
          snapshot: { key: "DEL_KEY", value: "old", comment: "", isRedacted: false, tags: [] }
        }
      ],
      skipRedacted: false
    });
    expect(plan.operations).toEqual([
      { action: "delete", secretKey: "NEW_KEY" },
      { action: "upsert", secretKey: "DEL_KEY", value: "old", comment: "", tags: [] }
    ]);
  });
});
