import { beforeEach, describe, expect, it, vi } from "vitest";

import { secretChangeCeApplyCommitsFactory } from "./secret-change-ce-apply-fns";

const fns = vi.hoisted(() => ({
  fnSecretBulkInsert: vi.fn(async () => []),
  fnSecretBulkUpdate: vi.fn(async () => []),
  fnSecretBulkDelete: vi.fn(async () => [])
}));
vi.mock("@app/services/secret-v2-bridge/secret-v2-bridge-fns", () => fns);
vi.mock("@app/services/secret-v2-bridge/secret-write-cipher-fns", () => ({
  prepareSecretWriteCiphers: vi.fn(async () => ({
    secretManager: { decryptor: ({ cipherTextBlob }: { cipherTextBlob: Buffer }) => cipherTextBlob },
    blindIndexer: { generateBlindIndexes: vi.fn(async () => ({ secretValueBlindIndex: "b" })) }
  }))
}));
vi.mock("@app/services/secret-v2-bridge/secret-size-limit-fns", () => ({
  startDeferredFolderSizeCheck: vi.fn(async () => async () => {})
}));

type TCall = {
  eventScope: unknown;
  inputSecrets: {
    key?: string;
    tagIds?: string[];
    type?: string;
    references: unknown[];
    filter: unknown;
    data: { encryptedValue?: Buffer };
  }[] &
    unknown[];
};
const tx = {} as never;
const build = (folder: unknown = { environmentSlug: "prod", path: "/apps" }) =>
  secretChangeCeApplyCommitsFactory({
    kmsDataKeyService: {} as never,
    folderDAL: { findSecretPathByFolderIds: vi.fn(async () => (folder ? [folder] : [])) } as never,
    secretDAL: { sumSecretBytesInFolder: vi.fn() } as never,
    secretVersionDAL: {} as never,
    secretTagDAL: {} as never,
    secretVersionTagDAL: {} as never,
    resourceMetadataDAL: {} as never,
    folderCommitService: {} as never,
    secretQueueService: {} as never,
    eventEmitter: {} as never
  });

const args = (commits: object[]) => ({
  folderId: "f-1",
  projectId: "p-1",
  orgId: "o-1",
  commits: commits as never,
  actor: { type: "user", id: "u-1" },
  tx
});

beforeEach(() => vi.clearAllMocks());

describe("secretChangeCeApplyCommits", () => {
  it("routes each operation to its bulk function in the folder's scope", async () => {
    await build()(
      args([
        {
          id: "1",
          op: "create",
          key: "NEW",
          encryptedValue: Buffer.from(["v ", "$", "{a.B}"].join("")),
          tagIds: ["t-1"]
        },
        { id: "2", op: "update", key: "UPD", secretId: "s-2", secretVersion: "v", tagIds: [] },
        { id: "3", op: "delete", key: "DEL", secretId: "s-3", secretVersion: "v", tagIds: [] }
      ])
    );

    const insert = fns.fnSecretBulkInsert.mock.calls[0] as unknown as [TCall];
    expect(insert[0].eventScope).toEqual({ projectId: "p-1", environment: "prod", secretPath: "/apps" });
    expect(insert[0].inputSecrets[0]).toMatchObject({ key: "NEW", tagIds: ["t-1"], type: "shared" });
    expect(insert[0].inputSecrets[0].references.length).toBeGreaterThan(0);

    const update = fns.fnSecretBulkUpdate.mock.calls[0] as unknown as [TCall];
    expect(update[0].inputSecrets[0].filter).toEqual({ folderId: "f-1", id: "s-2" });
    expect(update[0].inputSecrets[0].data.encryptedValue).toBeUndefined();

    const del = fns.fnSecretBulkDelete.mock.calls[0] as unknown as [TCall];
    expect(del[0].inputSecrets).toEqual([{ type: "shared", secretKey: "DEL" }]);
  });

  it("skips the functions for operations the request does not hold", async () => {
    await build()(args([{ id: "1", op: "delete", key: "DEL", secretId: "s", secretVersion: "v", tagIds: [] }]));
    expect(fns.fnSecretBulkInsert).not.toHaveBeenCalled();
    expect(fns.fnSecretBulkUpdate).not.toHaveBeenCalled();
  });

  it("fails when the folder no longer exists", async () => {
    await expect(build(null)(args([]))).rejects.toThrow(/no longer exists/);
  });
});
