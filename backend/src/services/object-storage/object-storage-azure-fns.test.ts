import { RestError, StorageSharedKeyCredential } from "@azure/storage-blob";
import { describe, expect, it } from "vitest";

import { createAzureBucket, toAzureObjectStorageError } from "./object-storage-azure-fns";
import { ObjectStorageError } from "./object-storage-errors";
import { ObjectStorageErrorReason, ObjectStorageType } from "./object-storage-types";

const accountKey = Buffer.from("0123456789abcdef0123456789abcdef").toString("base64");

const build = () =>
  createAzureBucket({
    accountName: "acct",
    container: "logs",
    accountUrl: "https://acct.blob.core.windows.net",
    sharedKeyCredential: new StorageSharedKeyCredential("acct", accountKey),
    serviceClient: { getContainerClient: () => ({}) } as never
  });

describe("createAzureBucket", () => {
  it("signs a create-only upload link that cannot overwrite", async () => {
    const url = new URL(
      await build().presignCreateOnlyPut({ key: "a/b.log", contentLength: 5, sha256Base64: "x", expiresInSeconds: 60 })
    );
    expect(url.origin + url.pathname).toBe("https://acct.blob.core.windows.net/logs/a/b.log");
    expect(url.searchParams.get("sp")).toBe("c");
    expect(url.searchParams.get("spr")).toBe("https");
  });

  it("signs a read-only download link", async () => {
    const url = new URL(await build().presignGet("a/b.log", 60));
    expect(url.searchParams.get("sp")).toBe("r");
  });
});

describe("toAzureObjectStorageError", () => {
  const map = (statusCode: number, code?: string) =>
    toAzureObjectStorageError(new RestError("boom", { statusCode, code }), {
      bucket: "logs",
      step: "list"
    }) as ObjectStorageError;

  it("tells a bad key from a missing permission and a missing container", () => {
    expect(map(403, "AuthenticationFailed").reason).toBe(ObjectStorageErrorReason.CredentialsInvalid);
    expect(map(403, "AuthorizationFailure").reason).toBe(ObjectStorageErrorReason.AccessDenied);
    expect(map(404, "ContainerNotFound").reason).toBe(ObjectStorageErrorReason.BucketNotFound);
    expect(map(503, "ServerBusy").reason).toBe(ObjectStorageErrorReason.Temporary);
    expect(map(503).storageType).toBe(ObjectStorageType.AzureBlob);
  });
});
