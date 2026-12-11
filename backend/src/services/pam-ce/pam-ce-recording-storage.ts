import { ProjectType } from "@app/db/schemas";
import { BadRequestError } from "@app/lib/errors";
import { AWSRegion } from "@app/services/app-connection/app-connection-enums";
import { ObjectStorageError } from "@app/services/object-storage/object-storage-errors";
import { defineStorageNamespace } from "@app/services/object-storage/object-storage-namespace-fns";
import { TObjectStorageServiceFactory } from "@app/services/object-storage/object-storage-service";
import {
  ObjectStorageErrorReason,
  ObjectStorageType,
  TStorageConfig
} from "@app/services/object-storage/object-storage-types";

import { PAM_MAX_DB_RECORDING_BYTES } from "./pam-ce-fns";
import { TPamRecordingStorageSaveInput, TPamRecordingStorageSaveResult, TPamSessionRecordingRow } from "./pam-ce-types";

export const PamRecordingsNamespace = defineStorageNamespace({
  id: "pam.session-recordings",
  product: ProjectType.PAM,
  path: "sessions/{sessionId}/recordings/{file}"
});

export type TPamRecordingSettings = {
  recordingStorageBackend: string;
  recordingStorageType?: string | null;
  storageAppConnectionId?: string | null;
  storageBucket?: string | null;
  storageRegion?: string | null;
  storageKeyPrefix?: string | null;
  recordingRetentionDays?: number | null;
};

export const createDbPamRecordingStorage = (maxBytes = PAM_MAX_DB_RECORDING_BYTES) => ({
  backend: "db" as const,
  save: async (input: TPamRecordingStorageSaveInput): Promise<TPamRecordingStorageSaveResult> => {
    if (input.cipherTextBlob.byteLength > maxBytes) {
      throw new BadRequestError({
        message: `Session recording exceeds DB storage limit of ${maxBytes} bytes. Configure object storage for larger recordings.`
      });
    }
    return {
      storageBackend: "db",
      encryptedBlob: input.cipherTextBlob,
      storageUri: null,
      sizeBytes: input.cipherTextBlob.byteLength
    };
  },
  load: async (record: Pick<TPamSessionRecordingRow, "encryptedBlob">) => {
    if (!record.encryptedBlob) {
      throw new BadRequestError({ message: "DB recording blob is missing." });
    }
    return record.encryptedBlob;
  }
});

export const toPamObjectStorageConfig = (settings: TPamRecordingSettings | null | undefined): TStorageConfig | null => {
  if (!settings || settings.recordingStorageBackend !== "object-storage") return null;
  const appConnectionId = settings.storageAppConnectionId ?? "";
  const bucket = settings.storageBucket ?? "";
  const keyPrefix = settings.storageKeyPrefix ?? null;
  switch (settings.recordingStorageType) {
    case "default":
      return { storageType: ObjectStorageType.Default };
    case "external":
      return {
        storageType: ObjectStorageType.External,
        appConnectionId,
        bucket,
        region: (settings.storageRegion ?? "us-east-1") as AWSRegion,
        keyPrefix,
        projectType: ProjectType.PAM
      };
    case "s3-compatible":
      return { storageType: ObjectStorageType.S3Compatible, appConnectionId, bucket, keyPrefix };
    case "azure-blob":
      return { storageType: ObjectStorageType.AzureBlob, appConnectionId, container: bucket, keyPrefix };
    default:
      return null;
  }
};

const REASON_MESSAGE: Record<ObjectStorageErrorReason, string> = {
  [ObjectStorageErrorReason.Temporary]: "The recording storage did not answer. Try again in a moment.",
  [ObjectStorageErrorReason.CredentialsInvalid]: "The recording storage rejected its credentials.",
  [ObjectStorageErrorReason.AccessDenied]:
    "The recording storage denied access. Check the permissions of its credentials.",
  [ObjectStorageErrorReason.BucketNotFound]: "The recording storage bucket or container was not found.",
  [ObjectStorageErrorReason.Rejected]: "The recording storage rejected the request.",
  [ObjectStorageErrorReason.ConnectionInvalid]: "The app connection used for recording storage is missing or invalid.",
  [ObjectStorageErrorReason.Unconfigured]: "This instance has no default object storage configured."
};

export const describeStorageError = (error: unknown) =>
  error instanceof ObjectStorageError ? new BadRequestError({ message: REASON_MESSAGE[error.reason] }) : error;

export const createPamRecordingStorageResolver = ({
  objectStorage,
  getSettings
}: {
  objectStorage: Pick<TObjectStorageServiceFactory, "at">;
  getSettings: (orgId: string) => Promise<TPamRecordingSettings | null>;
}) => {
  const dbStorage = createDbPamRecordingStorage();

  const folderFor = async (config: TStorageConfig, orgId: string, sessionId: string) => {
    const location = await objectStorage.at(config).forOrg(orgId);
    return location.namespace(PamRecordingsNamespace).folder({ sessionId });
  };

  const save = async (
    input: TPamRecordingStorageSaveInput,
    preferredBackend?: "db" | "object-storage"
  ): Promise<TPamRecordingStorageSaveResult> => {
    const settings = await getSettings(input.orgId);
    const config = preferredBackend === "db" ? null : toPamObjectStorageConfig(settings);
    if (!config) {
      if (preferredBackend === "object-storage") {
        throw new BadRequestError({ message: "Object storage is requested for recordings but is not configured." });
      }
      return dbStorage.save(input);
    }
    try {
      const folder = await folderFor(config, input.orgId, input.sessionId);
      const { key } = await folder.put({
        name: `${input.recordingId}.enc`,
        body: input.cipherTextBlob,
        retentionDays: settings?.recordingRetentionDays
      });
      return {
        storageBackend: "object-storage",
        encryptedBlob: null,
        storageUri: key,
        sizeBytes: input.cipherTextBlob.byteLength
      };
    } catch (error) {
      throw describeStorageError(error);
    }
  };

  const load = async (
    record: Pick<TPamSessionRecordingRow, "orgId" | "sessionId" | "storageBackend" | "encryptedBlob" | "storageUri">
  ): Promise<Buffer> => {
    if (record.storageBackend === "db") return dbStorage.load(record);
    if (record.storageBackend !== "object-storage") {
      throw new BadRequestError({
        message: "This recording was stored with the old S3 settings, which are no longer supported."
      });
    }
    const config = toPamObjectStorageConfig(await getSettings(record.orgId));
    if (!config || !record.storageUri) {
      throw new BadRequestError({ message: "Recording object storage is not configured for this organization." });
    }
    try {
      const folder = await folderFor(config, record.orgId, record.sessionId);
      return await folder.get(record.storageUri);
    } catch (error) {
      throw describeStorageError(error);
    }
  };

  return { save, load };
};
