import { describe, expect, it } from "vitest";

import { encodeAdUnicodePwd, validatePamRecordingStorageInput } from "./pam-ce-ad-fns";

describe("pam-ce-ad-fns (Stage 7 AD & Recording Storage TDD)", () => {
  it("encodes Active Directory unicodePwd as quoted UTF-16LE buffer", () => {
    const buf = encodeAdUnicodePwd("P@ss1234!");
    expect(buf.toString("utf16le")).toBe('"P@ss1234!"');
    expect(buf.length).toBe('"P@ss1234!"'.length * 2);
  });

  it("requires a connection and a bucket for every object storage type but the default", () => {
    expect(() =>
      validatePamRecordingStorageInput({
        recordingStorageBackend: "object-storage",
        recordingStorageType: "s3-compatible"
      })
    ).toThrow(/connection/i);
    expect(() =>
      validatePamRecordingStorageInput({
        recordingStorageBackend: "object-storage",
        recordingStorageType: "azure-blob",
        storageAppConnectionId: "c1"
      })
    ).toThrow(/container/i);
    expect(() => validatePamRecordingStorageInput({ recordingStorageBackend: "object-storage" })).toThrow(
      /storage type/i
    );

    const ok = validatePamRecordingStorageInput({
      recordingStorageBackend: "object-storage",
      recordingStorageType: "external",
      storageAppConnectionId: "c1",
      storageBucket: " pam-recordings ",
      storageRegion: "eu-west-1",
      recordingRetentionDays: 180
    });
    expect(ok).toMatchObject({
      recordingStorageType: "external",
      storageBucket: "pam-recordings",
      storageRegion: "eu-west-1",
      recordingRetentionDays: 180
    });
  });

  it("clears the storage fields when recordings stay in the database", () => {
    expect(
      validatePamRecordingStorageInput({
        recordingStorageBackend: "db",
        recordingStorageType: "default",
        storageBucket: "ignored"
      })
    ).toMatchObject({ recordingStorageType: null, storageBucket: null, storageAppConnectionId: null });
  });
});
