import { BadRequestError } from "@app/lib/errors";

export const encodeAdUnicodePwd = (password: string): Buffer => {
  if (!password) {
    throw new BadRequestError({ message: "Active Directory password cannot be empty." });
  }
  return Buffer.from(`"${password}"`, "utf16le");
};

export type TPamRecordingStorageInput = {
  recordingStorageBackend: "db" | "object-storage";
  recordingStorageType?: "default" | "external" | "s3-compatible" | "azure-blob" | null;
  storageAppConnectionId?: string | null;
  storageBucket?: string | null;
  storageRegion?: string | null;
  storageKeyPrefix?: string | null;
  recordingRetentionDays?: number;
};

export const validatePamRecordingStorageInput = (input: TPamRecordingStorageInput) => {
  const retentionDays = input.recordingRetentionDays ?? 90;
  if (!Number.isInteger(retentionDays) || retentionDays < 1 || retentionDays > 3650) {
    throw new BadRequestError({
      message: "recordingRetentionDays must be an integer between 1 and 3650."
    });
  }
  const none = {
    recordingStorageBackend: input.recordingStorageBackend,
    recordingRetentionDays: retentionDays,
    recordingStorageType: null,
    storageAppConnectionId: null,
    storageBucket: null,
    storageRegion: null,
    storageKeyPrefix: null
  };
  if (input.recordingStorageBackend === "db") return none;

  const type = input.recordingStorageType;
  if (!type) throw new BadRequestError({ message: "Choose a storage type for object storage recordings." });
  if (type === "default") return { ...none, recordingStorageType: type };

  if (!input.storageAppConnectionId) {
    throw new BadRequestError({ message: "An app connection is required for this storage type." });
  }
  const bucket = input.storageBucket?.trim();
  if (!bucket) {
    throw new BadRequestError({
      message: type === "azure-blob" ? "A container name is required." : "A bucket name is required."
    });
  }
  const region = input.storageRegion?.trim();
  if (type === "external" && !region) {
    throw new BadRequestError({ message: "A region is required for an AWS bucket." });
  }
  return {
    ...none,
    recordingStorageType: type,
    storageAppConnectionId: input.storageAppConnectionId,
    storageBucket: bucket,
    storageRegion: type === "external" ? (region ?? null) : null,
    storageKeyPrefix: input.storageKeyPrefix?.trim() || null
  };
};
