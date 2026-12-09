import { describe, expect, it } from "vitest";

import { encodeAdUnicodePwd, validatePamRecordingStorageInput } from "./pam-ce-ad-fns";

describe("pam-ce-ad-fns (Stage 7 AD & Recording Storage TDD)", () => {
  it("encodes Active Directory unicodePwd as quoted UTF-16LE buffer", () => {
    const buf = encodeAdUnicodePwd("P@ss1234!");
    expect(buf.toString("utf16le")).toBe('"P@ss1234!"');
    expect(buf.length).toBe('"P@ss1234!"'.length * 2);
  });

  it("validates S3 recording storage settings and requires bucket when backend is s3", () => {
    expect(() =>
      validatePamRecordingStorageInput({
        recordingStorageBackend: "s3",
        recordingRetentionDays: 90,
        s3Bucket: ""
      })
    ).toThrow(/bucket/i);

    const ok = validatePamRecordingStorageInput({
      recordingStorageBackend: "s3",
      recordingRetentionDays: 180,
      s3Bucket: "pam-recordings",
      s3Region: "us-east-1"
    });
    expect(ok.recordingStorageBackend).toBe("s3");
    expect(ok.recordingRetentionDays).toBe(180);
  });
});
