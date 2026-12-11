import {
  BlobSASPermissions,
  BlobServiceClient,
  generateBlobSASQueryParameters,
  RestError,
  SASProtocol,
  StorageSharedKeyCredential
} from "@azure/storage-blob";

import { ObjectStorageError } from "./object-storage-errors";
import { ObjectStorageErrorReason, ObjectStorageType, TObjectBucket } from "./object-storage-types";

const TEMPORARY_STATUS = new Set([408, 429, 500, 502, 503, 504]);
const CREDENTIAL_CODES = new Set(["AuthenticationFailed", "InvalidAuthenticationInfo"]);
const NETWORK_ERROR_CODES = new Set(["ECONNREFUSED", "ECONNRESET", "ETIMEDOUT", "ENOTFOUND", "EAI_AGAIN", "EPIPE"]);

export const toAzureObjectStorageError = (
  error: unknown,
  { bucket, step }: { bucket: string; step?: "list" | "write" }
): Error => {
  if (error instanceof ObjectStorageError) return error;
  const code = (error as { code?: string } | null)?.code;
  const statusCode = error instanceof RestError ? error.statusCode : undefined;
  const isNetwork = typeof code === "string" && NETWORK_ERROR_CODES.has(code);
  if (!(error instanceof RestError) && !isNetwork) return error instanceof Error ? error : new Error(String(error));

  let reason = ObjectStorageErrorReason.Rejected;
  if (isNetwork || (statusCode !== undefined && TEMPORARY_STATUS.has(statusCode))) {
    reason = ObjectStorageErrorReason.Temporary;
  } else if (code !== undefined && CREDENTIAL_CODES.has(code)) {
    reason = ObjectStorageErrorReason.CredentialsInvalid;
  } else if (code === "ContainerNotFound" || statusCode === 404) {
    reason = ObjectStorageErrorReason.BucketNotFound;
  } else if (statusCode === 401 || statusCode === 403) {
    reason = ObjectStorageErrorReason.AccessDenied;
  }

  return new ObjectStorageError({
    reason,
    storageType: ObjectStorageType.AzureBlob,
    details: { bucket, step, awsErrorCode: code, httpStatus: statusCode }
  });
};

type TSigningKey = { sharedKeyCredential: StorageSharedKeyCredential } | { sharedKeyCredential: null };

// Azure's SAS cannot sign a body size, a body hash or If-None-Match, so overwrite protection comes from granting only
// the create permission, which lets a link write a blob that doesn't exist yet and nothing else. The upload must send
// "x-ms-blob-type: BlockBlob". Retention tags need a separate tag permission, so retention is left to a lifecycle rule.
export const createAzureBucket = ({
  accountName,
  container,
  accountUrl,
  sharedKeyCredential,
  serviceClient
}: {
  accountName: string;
  container: string;
  accountUrl: string;
  serviceClient: BlobServiceClient;
} & TSigningKey): TObjectBucket => {
  const containerClient = serviceClient.getContainerClient(container);

  const sign = async (key: string, permissions: string, expiresInSeconds: number) => {
    const startsOn = new Date(Date.now() - 60_000);
    const expiresOn = new Date(Date.now() + expiresInSeconds * 1000);
    const options = {
      containerName: container,
      blobName: key,
      permissions: BlobSASPermissions.parse(permissions),
      startsOn,
      expiresOn,
      protocol: SASProtocol.Https
    };
    const sas = sharedKeyCredential
      ? generateBlobSASQueryParameters(options, sharedKeyCredential)
      : generateBlobSASQueryParameters(
          options,
          await serviceClient.getUserDelegationKey(startsOn, expiresOn),
          accountName
        );
    return `${accountUrl}/${container}/${key.split("/").map(encodeURIComponent).join("/")}?${sas.toString()}`;
  };

  const presignCreateOnlyPut: TObjectBucket["presignCreateOnlyPut"] = ({ key, expiresInSeconds }) =>
    sign(key, "c", expiresInSeconds);

  const presignGet: TObjectBucket["presignGet"] = (key, expiresInSeconds) => sign(key, "r", expiresInSeconds);

  // Azure lists in key order but pages by token, so a key to start after is found by reading forward.
  const listPage: TObjectBucket["listPage"] = async ({ prefix, startAfter, maxKeys }) => {
    const objects: { key: string; size: number }[] = [];
    const pages = containerClient.listBlobsFlat({ prefix }).byPage({ maxPageSize: Math.max(maxKeys, 100) });
    // eslint-disable-next-line no-restricted-syntax
    for await (const page of pages) {
      // eslint-disable-next-line no-restricted-syntax
      for (const blob of page.segment.blobItems) {
        if (startAfter === undefined || blob.name > startAfter) {
          if (objects.length === maxKeys) return { objects, isTruncated: true };
          objects.push({ key: blob.name, size: blob.properties.contentLength ?? 0 });
        }
      }
    }
    return { objects, isTruncated: false };
  };

  const checkListAccess: TObjectBucket["checkListAccess"] = async (prefix) => {
    try {
      await containerClient.listBlobsFlat({ prefix }).byPage({ maxPageSize: 1 }).next();
      return { ok: true };
    } catch (error) {
      return { ok: false, error };
    }
  };

  const writeTestObject: TObjectBucket["writeTestObject"] = async (key) => {
    try {
      const body = Buffer.from("infisical-access-check");
      await containerClient.getBlockBlobClient(key).upload(body, body.length);
      return { ok: true };
    } catch (error) {
      return { ok: false, error };
    }
  };

  const putObject: TObjectBucket["putObject"] = async ({ key, body }) => {
    await containerClient
      .getBlockBlobClient(key)
      .upload(body, body.byteLength, { conditions: { ifNoneMatch: "*" } });
  };

  const getObject: TObjectBucket["getObject"] = (key) => containerClient.getBlobClient(key).downloadToBuffer();

  return { presignCreateOnlyPut, presignGet, listPage, checkListAccess, writeTestObject, putObject, getObject };
};
