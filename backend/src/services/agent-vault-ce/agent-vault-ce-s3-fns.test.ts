import { describe, expect, it } from "vitest";

import {
  buildAvS3LogObjectKey,
  validateAvS3StorageInput
} from "./agent-vault-ce-s3-fns";

describe("agent-vault-ce-s3-fns (S3 session logs)", () => {
  it("validates S3 session log storage input and builds deterministic encrypted key path", () => {
    expect(() =>
      validateAvS3StorageInput({ storageBackend: "s3", s3Bucket: "" })
    ).toThrow(/s3Bucket/i);

    const key = buildAvS3LogObjectKey({
      prefix: "agent-vault-logs/",
      projectId: "proj-1",
      logId: "log-123",
      date: new Date("2026-12-10T10:00:00Z")
    });
    expect(key).toBe("agent-vault-logs/proj-1/2026-12-10/log-123.enc");
  });
});
