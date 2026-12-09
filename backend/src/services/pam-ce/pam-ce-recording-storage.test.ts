import { describe, expect, it, vi } from "vitest";

import {
  createDbPamRecordingStorage,
  createDualPamRecordingStorage,
  createS3PamRecordingStorage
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
      dbStorage.save({
        orgId: "org-1",
        sessionId: "sess-1",
        recordingId: "rec-2",
        cipherTextBlob: Buffer.alloc(64)
      })
    ).rejects.toThrow("exceeds DB storage limit");
  });

  it("stores and transparently loads encrypted recordings via S3 storage backend", async () => {
    const store = new Map<string, Buffer>();
    const fakeS3 = {
      send: vi.fn(async (cmd: { input: { Bucket: string; Key: string; Body?: Buffer } }) => {
        const mapKey = `${cmd.input.Bucket}/${cmd.input.Key}`;
        if (cmd.input.Body) {
          store.set(mapKey, Buffer.from(cmd.input.Body));
          return {};
        }
        const blob = store.get(mapKey);
        return {
          Body: {
            transformToByteArray: async () => new Uint8Array(blob ?? Buffer.alloc(0))
          }
        };
      })
    };

    const s3Storage = createS3PamRecordingStorage(
      { bucket: "pam-bucket", region: "ap-northeast-2", keyPrefix: "recordings" },
      fakeS3 as never
    );
    const saved = await s3Storage.save({
      orgId: "org-1",
      sessionId: "sess-2",
      recordingId: "rec-2",
      cipherTextBlob: Buffer.from("s3-encrypted-bytes")
    });
    expect(saved.storageBackend).toBe("s3");
    expect(saved.encryptedBlob).toBeNull();
    expect(saved.storageUri).toBe("s3://pam-bucket/recordings/org-1/sess-2/rec-2.enc");
    expect((await s3Storage.load(saved)).toString("utf8")).toBe("s3-encrypted-bytes");

    const dual = createDualPamRecordingStorage(
      { bucket: "pam-bucket", region: "ap-northeast-2" },
      fakeS3 as never
    );
    expect(dual.getActiveBackend()).toBe("s3");
    const dbRes = await dual.save(
      {
        orgId: "org-1",
        sessionId: "sess-3",
        recordingId: "rec-3",
        cipherTextBlob: Buffer.from("db-fallback")
      },
      "db"
    );
    expect(dbRes.storageBackend).toBe("db");
    expect((await dual.load(dbRes)).toString("utf8")).toBe("db-fallback");
  });
});
