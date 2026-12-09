import { BadRequestError } from "@app/lib/errors";

export const encodeAdUnicodePwd = (password: string): Buffer => {
  if (!password) {
    throw new BadRequestError({ message: "Active Directory password cannot be empty." });
  }
  return Buffer.from(`"${password}"`, "utf16le");
};

export const validatePamRecordingStorageInput = (input: {
  recordingStorageBackend: "db" | "s3";
  recordingRetentionDays?: number;
  s3Bucket?: string | null;
  s3Region?: string | null;
  s3Endpoint?: string | null;
  s3ForcePathStyle?: boolean;
}) => {
  const retentionDays = input.recordingRetentionDays ?? 90;
  if (!Number.isInteger(retentionDays) || retentionDays < 1 || retentionDays > 3650) {
    throw new BadRequestError({
      message: "recordingRetentionDays must be an integer between 1 and 3650."
    });
  }
  if (input.recordingStorageBackend === "s3" && !input.s3Bucket?.trim()) {
    throw new BadRequestError({
      message: "s3Bucket is required when recordingStorageBackend is 's3'."
    });
  }
  return {
    recordingStorageBackend: input.recordingStorageBackend,
    recordingRetentionDays: retentionDays,
    s3Bucket: input.s3Bucket?.trim() || null,
    s3Region: input.s3Region?.trim() || "us-east-1",
    s3Endpoint: input.s3Endpoint?.trim() || null,
    s3ForcePathStyle: Boolean(input.s3ForcePathStyle)
  };
};
