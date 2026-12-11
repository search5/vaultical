import { describe, expect, it, vi } from "vitest";

import { ActorType } from "@app/lib/auth/actor-types";

import { secretChangeCeBridgeServiceFactory } from "./secret-change-ce-bridge-service";

vi.mock("@app/services/secret-v2-bridge/secret-write-cipher-fns", () => ({
  prepareSecretWriteCiphers: vi.fn(async () => ({
    secretManager: { encryptor: ({ plainText }: { plainText: Buffer }) => ({ cipherTextBlob: plainText }) },
    blindIndexer: {}
  }))
}));

const actor = { principal: { type: ActorType.USER, id: "u-1" }, org: { id: "org-1" } } as never;
const policy = { id: "pol-1" } as never;
const tx = {} as never;

const build = (opts: { existing?: { id: string; key: string }[]; tags?: { id: string; slug: string }[] } = {}) => {
  const assert = vi.fn();
  const validateSecrets = vi.fn(async () => {});
  const createRequest = vi.fn(async () => ({
    approvalRequestId: "req-1",
    secretChangeId: "sc-1",
    slug: "ABC",
    notifyApprovers: vi.fn(async () => {})
  }));
  const service = secretChangeCeBridgeServiceFactory({
    secretsPermissionService: { getSecretsPermission: vi.fn(async () => ({ permission: { assert } })) } as never,
    kmsDataKeyService: {} as never,
    folderDAL: { findBySecretPath: vi.fn(async () => ({ id: "f-1", envId: "env-1" })) } as never,
    secretDAL: {
      find: vi.fn(async () => opts.existing ?? []),
      transaction: vi.fn(async (fn: (t: unknown) => Promise<unknown>) => fn(tx))
    } as never,
    secretVersionDAL: {
      findLatestVersionMany: vi.fn(async () =>
        Object.fromEntries((opts.existing ?? []).map((s) => [s.id, { id: `v-${s.id}` }]))
      )
    } as never,
    secretTagDAL: { find: vi.fn(async () => opts.tags ?? []) } as never,
    requestService: { createRequest } as never,
    secretValidationRuleService: { validateSecrets } as never
  });
  return { service, createRequest, assert, validateSecrets };
};

const base = { policy, secretPath: "/", environment: "prod", projectId: "p-1", actor };

describe("secretChangeCeBridgeService.generateSecretApprovalRequestV2Bridge", () => {
  it("turns a create into an encrypted commit and opens one request", async () => {
    const { service, createRequest, assert } = build();
    const result = await service.generateSecretApprovalRequestV2Bridge({
      ...base,
      data: { create: [{ secretKey: "NEW", secretValue: "v", secretComment: "c" }] }
    } as never);

    const [input] = createRequest.mock.calls[0] as unknown as [
      { commits: { op: string; key: string; encryptedValue: Buffer }[] }
    ];
    expect(input.commits).toHaveLength(1);
    expect(input.commits[0]).toMatchObject({ op: "create", key: "NEW" });
    expect(input.commits[0].encryptedValue.toString()).toBe("v");
    expect(assert).toHaveBeenCalledWith(expect.objectContaining({ action: "create" }));
    expect(result).toMatchObject({ id: "req-1", slug: "ABC", committerUserId: "u-1" });
  });

  it("refuses to create a secret that already exists", async () => {
    const { service } = build({ existing: [{ id: "s-1", key: "A" }] });
    await expect(
      service.generateSecretApprovalRequestV2Bridge({
        ...base,
        data: { create: [{ secretKey: "A", secretValue: "x" }] }
      } as never)
    ).rejects.toThrow(/already exists/);
  });

  it("pins an update to the secret's latest version and supports a rename", async () => {
    const { service, createRequest } = build({ existing: [{ id: "s-1", key: "OLD" }] });
    await service.generateSecretApprovalRequestV2Bridge({
      ...base,
      data: { update: [{ secretKey: "OLD", newSecretName: "NEW", secretValue: "v2" }] }
    } as never);
    const [input] = createRequest.mock.calls[0] as unknown as [{ commits: object[] }];
    expect(input.commits[0]).toMatchObject({ op: "update", key: "NEW", secretId: "s-1", secretVersion: "v-s-1" });
  });

  it("refuses to update or delete a secret that does not exist", async () => {
    const { service } = build();
    await expect(
      service.generateSecretApprovalRequestV2Bridge({ ...base, data: { delete: [{ secretKey: "NOPE" }] } } as never)
    ).rejects.toThrow(/not found/i);
  });

  it("refuses an unknown tag", async () => {
    const { service } = build({ tags: [] });
    await expect(
      service.generateSecretApprovalRequestV2Bridge({
        ...base,
        data: { create: [{ secretKey: "N", secretValue: "v", tagIds: ["t-1"] }] }
      } as never)
    ).rejects.toThrow(/tag/i);
  });

  it("validates the new values against the project's secret rules before opening the request", async () => {
    const { service, validateSecrets, createRequest } = build();
    await service.generateSecretApprovalRequestV2Bridge({
      ...base,
      data: { create: [{ secretKey: "NEW", secretValue: "v" }] }
    } as never);
    expect(validateSecrets).toHaveBeenCalledWith(
      expect.objectContaining({ envId: "env-1", secrets: [expect.objectContaining({ key: "NEW", value: "v" })] }),
      undefined
    );
    expect(createRequest).toHaveBeenCalled();
  });
});
