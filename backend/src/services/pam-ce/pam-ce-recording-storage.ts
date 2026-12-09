import { GetObjectCommand, PutObjectCommand, S3Client } from "@aws-sdk/client-s3";

import { BadRequestError } from "@app/lib/errors";

import { PAM_MAX_DB_RECORDING_BYTES } from "./pam-ce-fns";
import {
  TPamRecordingStorage,
  TPamRecordingStorageSaveInput,
  TPamRecordingStorageSaveResult,
  TPamSessionRecordingRow
} from "./pam-ce-types";

export const createDbPamRecordingStorage = (
  maxBytes = PAM_MAX_DB_RECORDING_BYTES
): TPamRecordingStorage => ({
  backend: "db",
  save: async (input: TPamRecordingStorageSaveInput): Promise<TPamRecordingStorageSaveResult> => {
    if (input.cipherTextBlob.byteLength > maxBytes) {
      throw new BadRequestError({
        message: `Session recording exceeds DB storage limit of ${maxBytes} bytes. Configure S3 storage backend for larger recordings.`
      });
    }
    return {
      storageBackend: "db",
      encryptedBlob: input.cipherTextBlob,
      storageUri: null,
      sizeBytes: input.cipherTextBlob.byteLength
    };
  },
  load: async (record) => {
    if (!record.encryptedBlob) {
      throw new BadRequestError({ message: "DB recording blob is missing." });
    }
    return record.encryptedBlob;
  }
});

export type TS3PamRecordingStorageConfig = {
  bucket: string;
  region: string;
  endpoint?: string;
  forcePathStyle?: boolean;
  accessKeyId?: string;
  secretAccessKey?: string;
  keyPrefix?: string;
};

export const createS3PamRecordingStorage = (
  cfg: TS3PamRecordingStorageConfig,
  injectedClient?: Pick<S3Client, "send">
): TPamRecordingStorage => {
  const client =
    injectedClient ??
    new S3Client({
      region: cfg.region,
      ...(cfg.endpoint ? { endpoint: cfg.endpoint } : {}),
      ...(cfg.forcePathStyle !== undefined ? { forcePathStyle: cfg.forcePathStyle } : {}),
      ...(cfg.accessKeyId && cfg.secretAccessKey
        ? {
            credentials: {
              accessKeyId: cfg.accessKeyId,
              secretAccessKey: cfg.secretAccessKey
            }
          }
        : {})
    });

  const prefix = (cfg.keyPrefix ?? "pam-recordings").replace(/^\/+|\/+$/g, "");

  return {
    backend: "s3",
    save: async (input: TPamRecordingStorageSaveInput): Promise<TPamRecordingStorageSaveResult> => {
      const key = `${prefix}/${input.orgId}/${input.sessionId}/${input.recordingId}.enc`;
      await client.send(
        new PutObjectCommand({
          Bucket: cfg.bucket,
          Key: key,
          Body: input.cipherTextBlob,
          ContentType: "application/octet-stream"
        })
      );
      return {
        storageBackend: "s3",
        encryptedBlob: null,
        storageUri: `s3://${cfg.bucket}/${key}`,
        sizeBytes: input.cipherTextBlob.byteLength
      };
    },
    load: async (
      record: Pick<TPamSessionRecordingRow, "storageBackend" | "encryptedBlob" | "storageUri">
    ): Promise<Buffer> => {
      if (!record.storageUri || !record.storageUri.startsWith("s3://")) {
        throw new BadRequestError({ message: "Invalid S3 recording URI." });
      }
      const withoutScheme = record.storageUri.slice("s3://".length);
      const slashIdx = withoutScheme.indexOf("/");
      if (slashIdx === -1) {
        throw new BadRequestError({ message: "Malformed S3 recording URI." });
      }
      const bucket = withoutScheme.slice(0, slashIdx);
      const key = withoutScheme.slice(slashIdx + 1);
      const resp = await client.send(new GetObjectCommand({ Bucket: bucket, Key: key }));
      if (!resp.Body) {
        throw new BadRequestError({ message: "Empty S3 recording response body." });
      }
      const bytes = await resp.Body.transformToByteArray();
      return Buffer.from(bytes);
    }
  };
};

export const createDualPamRecordingStorage = (
  s3Config?: TS3PamRecordingStorageConfig | null,
  s3Client?: Pick<S3Client, "send">
) => {
  const dbStorage = createDbPamRecordingStorage();
  const s3Storage = s3Config?.bucket ? createS3PamRecordingStorage(s3Config, s3Client) : null;

  return {
    getActiveBackend: (): "db" | "s3" => (s3Storage ? "s3" : "db"),
    save: async (
      input: TPamRecordingStorageSaveInput,
      preferredBackend?: "db" | "s3"
    ): Promise<TPamRecordingStorageSaveResult> => {
      if (preferredBackend === "s3" || (!preferredBackend && s3Storage)) {
        if (!s3Storage) {
          throw new BadRequestError({
            message: "S3 recording storage backend is requested but not configured."
          });
        }
        return s3Storage.save(input);
      }
      return dbStorage.save(input);
    },
    load: async (
      record: Pick<TPamSessionRecordingRow, "storageBackend" | "encryptedBlob" | "storageUri">
    ): Promise<Buffer> => {
      if (record.storageBackend === "s3") {
        if (!s3Storage) {
          throw new BadRequestError({
            message: "Recording is stored in S3, but S3 storage backend is not configured."
          });
        }
        return s3Storage.load(record);
      }
      return dbStorage.load(record);
    }
  };
};
