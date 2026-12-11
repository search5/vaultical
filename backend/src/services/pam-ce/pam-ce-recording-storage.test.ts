import { describe, expect, it, vi } from "vitest";

import { ObjectStorageType } from "@app/services/object-storage/object-storage-types";

import {
  createDbPamRecordingStorage,
  createPamRecordingStorageResolver,
  toPamObjectStorageConfig
} from "./pam-ce-recording-storage";

describe("pam-ce-recording-storage", () => {
  it("stores encrypted recordings in DB within size limit and rejects oversized blobs", async () => {
    const dbStorage = createDbPamRecordingStorage(32);
    const saved = await dbStorage.save({
      orgId: "org-1",
      sessionId: "sess-1",
      recordingId: "rec-1",
      cipherTextBlob: Buffer.from("encrypted-asciicast")
    });
    expect(saved.storageBackend).toBe("db");
    expect(saved.storageUri).toBeNull();
    expect(saved.sizeBytes).toBe(19);
    expect((await dbStorage.load(saved)).toString("utf8")).toBe("encrypted-asciicast");

    await expect(
      dbStorage.save({ orgId: "org-1", sessionId: "sess-1", recordingId: "rec-2", cipherTextBlob: Buffer.alloc(64) })
    ).rejects.toThrow("exceeds DB storage limit");
  });
});

describe("toPamObjectStorageConfig", () => {
  const base = { recordingStorageBackend: "object-storage", storageAppConnectionId: "c1", storageKeyPrefix: "pam" };

  it("maps each storage type to the module's config", () => {
    expect(toPamObjectStorageConfig({ ...base, recordingStorageType: "default" })).toEqual({
      storageType: ObjectStorageType.Default
    });
    expect(toPamObjectStorageConfig({ ...base, recordingStorageType: "s3-compatible", storageBucket: "b" })).toEqual({
      storageType: ObjectStorageType.S3Compatible,
      appConnectionId: "c1",
      bucket: "b",
      keyPrefix: "pam"
    });
    expect(toPamObjectStorageConfig({ ...base, recordingStorageType: "azure-blob", storageBucket: "logs" })).toEqual({
      storageType: ObjectStorageType.AzureBlob,
      appConnectionId: "c1",
      container: "logs",
      keyPrefix: "pam"
    });
    expect(
      toPamObjectStorageConfig({
        ...base,
        recordingStorageType: "external",
        storageBucket: "b",
        storageRegion: "eu-west-1"
      })
    ).toMatchObject({ storageType: ObjectStorageType.External, region: "eu-west-1", projectType: "pam" });
  });

  it("returns nothing when the org keeps recordings in the database", () => {
    expect(toPamObjectStorageConfig({ recordingStorageBackend: "db" })).toBeNull();
    expect(toPamObjectStorageConfig(null)).toBeNull();
  });
});

describe("createPamRecordingStorageResolver", () => {
  const put = vi.fn(async ({ name }: { name: string }) => ({ key: `folder/${name}` }));
  const get = vi.fn(async () => Buffer.from("cipher"));
  const forOrg = vi.fn(async () => ({
    namespace: () => ({ folder: () => ({ put, get }) })
  }));
  const objectStorage = { at: vi.fn(() => ({ forOrg })) } as never;
  const settings = {
    recordingStorageBackend: "object-storage",
    recordingStorageType: "default",
    recordingRetentionDays: 30
  };

  it("writes new recordings to the org's object storage and keeps the key", async () => {
    const resolver = createPamRecordingStorageResolver({
      objectStorage,
      getSettings: vi.fn(async () => settings)
    });
    const saved = await resolver.save({
      orgId: "o",
      sessionId: "s",
      recordingId: "r",
      cipherTextBlob: Buffer.from("cipher")
    });
    expect(saved).toEqual({
      storageBackend: "object-storage",
      encryptedBlob: null,
      storageUri: "folder/r.enc",
      sizeBytes: 6
    });
    expect(put).toHaveBeenCalledWith({ name: "r.enc", body: Buffer.from("cipher"), retentionDays: 30 });
  });

  it("falls back to the database for an org without object storage", async () => {
    const resolver = createPamRecordingStorageResolver({ objectStorage, getSettings: vi.fn(async () => null) });
    const saved = await resolver.save({
      orgId: "o",
      sessionId: "s",
      recordingId: "r",
      cipherTextBlob: Buffer.from("x")
    });
    expect(saved.storageBackend).toBe("db");
  });

  it("reads a stored recording back through its key, and refuses a legacy S3 one", async () => {
    const resolver = createPamRecordingStorageResolver({
      objectStorage,
      getSettings: vi.fn(async () => settings)
    });
    const record = {
      orgId: "o",
      sessionId: "s",
      storageBackend: "object-storage" as const,
      encryptedBlob: null,
      storageUri: "folder/r.enc"
    };
    expect((await resolver.load(record)).toString()).toBe("cipher");
    await expect(resolver.load({ ...record, storageBackend: "s3" as never })).rejects.toThrow("no longer supported");
  });
});
