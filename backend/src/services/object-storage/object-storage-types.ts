import { ProjectType } from "@app/db/schemas";
import { AWSRegion } from "@app/services/app-connection/app-connection-enums";

export enum ObjectStorageType {
  Default = "default",
  External = "external",
  S3Compatible = "s3-compatible",
  AzureBlob = "azure-blob"
}

export type TStorageConfig =
  | { storageType: ObjectStorageType.Default }
  | TS3CompatibleStorageConfig
  | TAzureBlobStorageConfig
  | {
      storageType: ObjectStorageType.External;
      appConnectionId: string;
      bucket: string;
      region: AWSRegion;
      keyPrefix?: string | null;
      // The product using the connection. It decides the external ID Infisical sends when it assumes the customer's IAM
      // role, which has to match the external ID in that role's trust policy.
      projectType: ProjectType;
    };

export type TS3CompatibleStorageConfig = {
  storageType: ObjectStorageType.S3Compatible;
  appConnectionId: string;
  bucket: string;
  keyPrefix?: string | null;
};

export type TAzureBlobStorageConfig = {
  storageType: ObjectStorageType.AzureBlob;
  appConnectionId: string;
  container: string;
  keyPrefix?: string | null;
};

export type TObjectBucketCheck = { ok: true } | { ok: false; error: unknown };

// What the service needs from a bucket, so each provider only implements its own signing and listing.
export type TObjectBucket = {
  presignCreateOnlyPut: (args: {
    key: string;
    contentLength: number;
    sha256Base64: string;
    expiresInSeconds: number;
    tagging?: string;
  }) => Promise<string>;
  presignGet: (key: string, expiresInSeconds: number) => Promise<string>;
  listPage: (args: {
    prefix: string;
    startAfter?: string;
    maxKeys: number;
  }) => Promise<{ objects: { key: string; size: number }[]; isTruncated: boolean }>;
  checkListAccess: (prefix: string) => Promise<TObjectBucketCheck>;
  writeTestObject: (key: string, tagging?: string) => Promise<TObjectBucketCheck>;
  // Fails when the key already holds an object, so a retry can't replace what an earlier write stored.
  putObject: (args: { key: string; body: Buffer; tagging?: string }) => Promise<void>;
  getObject: (key: string) => Promise<Buffer>;
};

export type TStorageNamespace = {
  id: string;
  product: ProjectType;
  path: string;
  // The path's pieces in order: a fixed word, or the name of an id the caller fills in.
  segments: ({ kind: "word"; value: string } | { kind: "id"; name: string })[];
};

export enum ObjectStorageErrorReason {
  Temporary = "temporary",
  CredentialsInvalid = "credentials-invalid",
  AccessDenied = "access-denied",
  BucketNotFound = "bucket-not-found",
  Rejected = "rejected",
  ConnectionInvalid = "connection-invalid",
  Unconfigured = "unconfigured"
}

export type TObjectStorageErrorDetails = {
  bucket?: string;
  region?: string;
  awsErrorCode?: string;
  httpStatus?: number;
  connectionName?: string;
  connectionApp?: string;
  isConnectionMissing?: boolean;
  step?: "list" | "write";
  cause?: string;
};
