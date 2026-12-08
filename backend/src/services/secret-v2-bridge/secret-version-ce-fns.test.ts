import { describe, expect, it } from "vitest";

import { BadRequestError } from "@app/lib/errors";

import {
  computeSecretVersionDiff,
  selectVersionsToPrune,
  TSecretVersionSnapshot,
  validateSecretVersionRollback
} from "./secret-version-ce-fns";

const makeSnapshot = (overrides: Partial<TSecretVersionSnapshot> = {}): TSecretVersionSnapshot => ({
  version: 1,
  key: "DB_PASSWORD",
  value: "initial-secret",
  comment: "initial",
  skipMultilineEncoding: false,
  tags: ["prod"],
  isRedacted: false,
  secretValueHidden: false,
  createdAt: new Date("2026-01-01T00:00:00.000Z"),
  ...overrides
});

describe("computeSecretVersionDiff", () => {
  it("detects value, comment, and tag changes between two versions", () => {
    const from = makeSnapshot({
      version: 1,
      value: "old-value",
      comment: "initial",
      tags: ["prod", "legacy"]
    });
    const to = makeSnapshot({
      version: 2,
      value: "new-value",
      comment: "rotated",
      tags: ["prod", "rotated"],
      createdAt: new Date("2026-01-02T00:00:00.000Z")
    });

    const diff = computeSecretVersionDiff({ secretId: "secret-1", from, to });

    expect(diff).toEqual({
      secretId: "secret-1",
      fromVersion: 1,
      toVersion: 2,
      keyChanged: false,
      valueChanged: true,
      commentChanged: true,
      skipMultilineEncodingChanged: false,
      tagsChanged: true,
      from: {
        ...from,
        tags: ["legacy", "prod"]
      },
      to: {
        ...to,
        tags: ["prod", "rotated"]
      },
      addedTags: ["rotated"],
      removedTags: ["legacy"]
    });
  });

  it("reports valueChanged=false when values match", () => {
    const from = makeSnapshot({ version: 1, value: "same-value" });
    const to = makeSnapshot({ version: 2, value: "same-value", comment: "comment only" });

    const diff = computeSecretVersionDiff({ secretId: "secret-1", from, to });

    expect(diff.valueChanged).toBe(false);
    expect(diff.commentChanged).toBe(true);
    expect(diff.tagsChanged).toBe(false);
    expect(diff.addedTags).toEqual([]);
    expect(diff.removedTags).toEqual([]);
  });

  it("masks raw values when secretValueHidden is true while still reporting valueChanged accurately", () => {
    const from = makeSnapshot({ version: 1, value: "secret-a", secretValueHidden: true });
    const to = makeSnapshot({ version: 2, value: "secret-b", secretValueHidden: true });

    const diff = computeSecretVersionDiff({ secretId: "secret-1", from, to });

    expect(diff.valueChanged).toBe(true);
    expect(diff.from.value).toBeNull();
    expect(diff.to.value).toBeNull();
  });

  it("returns null value for redacted snapshots and preserves isRedacted flag", () => {
    const from = makeSnapshot({ version: 1, value: "", isRedacted: true });
    const to = makeSnapshot({ version: 2, value: "live-value", isRedacted: false });

    const diff = computeSecretVersionDiff({ secretId: "secret-1", from, to });

    expect(diff.from.isRedacted).toBe(true);
    expect(diff.from.value).toBeNull();
    expect(diff.to.isRedacted).toBe(false);
    expect(diff.to.value).toBe("live-value");
    expect(diff.valueChanged).toBe(true);
  });

  it("detects key and skipMultilineEncoding changes", () => {
    const from = makeSnapshot({ version: 1, key: "OLD_KEY", skipMultilineEncoding: false });
    const to = makeSnapshot({ version: 2, key: "NEW_KEY", skipMultilineEncoding: true });

    const diff = computeSecretVersionDiff({ secretId: "secret-1", from, to });

    expect(diff.keyChanged).toBe(true);
    expect(diff.skipMultilineEncodingChanged).toBe(true);
  });

  it("throws BadRequestError when fromVersion equals toVersion", () => {
    const version = makeSnapshot({ version: 2 });

    expect(() => computeSecretVersionDiff({ secretId: "secret-1", from: version, to: version })).toThrow(
      BadRequestError
    );
  });
});

describe("validateSecretVersionRollback", () => {
  it("returns restore payload for a valid older version", () => {
    const target = makeSnapshot({
      version: 1,
      value: "v1-value",
      comment: "v1-comment",
      skipMultilineEncoding: true,
      tags: ["prod", "db"]
    });

    const payload = validateSecretVersionRollback({
      currentVersion: 3,
      target,
      allowRedacted: false
    });

    expect(payload).toEqual({
      secretKey: "DB_PASSWORD",
      secretValue: "v1-value",
      secretComment: "v1-comment",
      skipMultilineEncoding: true,
      tags: ["prod", "db"],
      restoredFromVersion: 1
    });
  });

  it("throws BadRequestError when attempting to roll back to the current latest version", () => {
    const target = makeSnapshot({ version: 3 });

    expect(() =>
      validateSecretVersionRollback({
        currentVersion: 3,
        target,
        allowRedacted: false
      })
    ).toThrow(BadRequestError);
  });

  it("throws BadRequestError when target version is redacted and allowRedacted is false", () => {
    const target = makeSnapshot({ version: 1, isRedacted: true, value: "" });

    expect(() =>
      validateSecretVersionRollback({
        currentVersion: 2,
        target,
        allowRedacted: false
      })
    ).toThrow(BadRequestError);
  });

  it("restores with empty string when target version is redacted and allowRedacted is true", () => {
    const target = makeSnapshot({ version: 1, isRedacted: true, value: "stale-value" });

    const payload = validateSecretVersionRollback({
      currentVersion: 2,
      target,
      allowRedacted: true
    });

    expect(payload.secretValue).toBe("");
    expect(payload.restoredFromVersion).toBe(1);
  });
});

describe("selectVersionsToPrune", () => {
  const now = new Date("2026-06-01T00:00:00.000Z");

  const makeEntry = (version: number, daysAgo: number) => ({
    id: `v-${version}`,
    version,
    createdAt: new Date(now.getTime() - daysAgo * 24 * 60 * 60 * 1000)
  });

  it("returns empty list when both maxVersions and retentionDays are null", () => {
    const versions = [makeEntry(1, 100), makeEntry(2, 50), makeEntry(3, 1)];

    expect(
      selectVersionsToPrune({
        versions,
        policy: { maxVersions: null, retentionDays: null },
        now
      })
    ).toEqual([]);
  });

  it("prunes oldest versions exceeding maxVersions while keeping newest versions", () => {
    const versions = [makeEntry(1, 40), makeEntry(2, 30), makeEntry(3, 20), makeEntry(4, 10)];

    expect(
      selectVersionsToPrune({
        versions,
        policy: { maxVersions: 2, retentionDays: null },
        now
      })
    ).toEqual(["v-1", "v-2"]);
  });

  it("prunes versions older than retentionDays", () => {
    const versions = [makeEntry(1, 45), makeEntry(2, 31), makeEntry(3, 10)];

    expect(
      selectVersionsToPrune({
        versions,
        policy: { maxVersions: null, retentionDays: 30 },
        now
      })
    ).toEqual(["v-1", "v-2"]);
  });

  it("never prunes the latest version even if it exceeds retentionDays", () => {
    const versions = [makeEntry(1, 120), makeEntry(2, 90), makeEntry(3, 60)];

    expect(
      selectVersionsToPrune({
        versions,
        policy: { maxVersions: null, retentionDays: 30 },
        now
      })
    ).toEqual(["v-1", "v-2"]);
  });

  it("applies the union of maxVersions and retentionDays while protecting the latest version", () => {
    const versions = [makeEntry(1, 50), makeEntry(2, 40), makeEntry(3, 5), makeEntry(4, 2), makeEntry(5, 1)];

    expect(
      selectVersionsToPrune({
        versions,
        policy: { maxVersions: 3, retentionDays: 30 },
        now
      })
    ).toEqual(["v-1", "v-2"]);
  });

  it("throws BadRequestError when policy bounds are invalid", () => {
    expect(() =>
      selectVersionsToPrune({
        versions: [makeEntry(1, 1)],
        policy: { maxVersions: 0, retentionDays: null },
        now
      })
    ).toThrow(BadRequestError);

    expect(() =>
      selectVersionsToPrune({
        versions: [makeEntry(1, 1)],
        policy: { maxVersions: null, retentionDays: 0 },
        now
      })
    ).toThrow(BadRequestError);
  });
});
