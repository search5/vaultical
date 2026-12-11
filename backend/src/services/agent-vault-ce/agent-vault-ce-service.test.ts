import { describe, expect, it, vi } from "vitest";

import { agentVaultCeServiceFactory } from "./agent-vault-ce-service";

describe("agent-vault-ce-service", () => {
  it("encrypts credentials via KMS on create and never returns plaintext in list", async () => {
    const store: Array<Record<string, unknown>> = [];
    const svc = agentVaultCeServiceFactory({
      agentVaultCeDAL: {
        createCredential: vi.fn().mockImplementation(async (data: Record<string, unknown>) => {
          const row: Record<string, unknown> = {
            id: "cred-1",
            ...data,
            createdAt: new Date(),
            updatedAt: new Date()
          };
          store.push(row);
          return row;
        }),
        listCredentials: vi.fn().mockImplementation(async () => store)
      } as never,
      kmsDataKeyService: {
        createCipherPairWithDataKey: vi.fn().mockResolvedValue({
          encryptor: ({ plainText }: { plainText: Buffer }) => ({
            cipherTextBlob: Buffer.from(`enc:${plainText.toString("utf8")}`)
          }),
          decryptor: ({ cipherTextBlob }: { cipherTextBlob: Buffer }) =>
            Buffer.from(cipherTextBlob.toString("utf8").replace(/^enc:/, ""))
        })
      },
      orgPermissionService: {
        getOrgPermission: vi.fn().mockResolvedValue({
          can: () => true,
          assert: () => undefined
        })
      } as never,
      keyStore: {} as never,
    avApproval: { requestApproval: vi.fn(), consumeGrant: vi.fn() } as never,
    describeActor: vi.fn().mockResolvedValue({ name: "Ada", email: "ada@example.com" })
    });

    const actor = {
      org: { id: "org-1" },
      principal: { type: "user", id: "user-1" }
    } as never;

    const created = await svc.createCredential(actor, "proj-1", {
      name: "OpenAI Prod",
      slug: "openai-prod",
      authType: "bearer_token",
      payload: { token: "example-bearer-fixture-0001" },
      allowedHosts: ["api.openai.com"]
    });

    expect(created.hasCredentials).toBe(true);
    expect("encryptedPayload" in created).toBe(false);
    const list = await svc.listCredentials(actor, "proj-1");
    expect(list).toHaveLength(1);
    expect(list[0].slug).toBe("openai-prod");
  });

  it("prunes session logs after 30 days by default", async () => {
    const pruneOldSessionLogs = vi.fn().mockResolvedValue(0);
    const svc = agentVaultCeServiceFactory({
      agentVaultCeDAL: { pruneOldSessionLogs } as never,
      kmsDataKeyService: {} as never,
      orgPermissionService: {} as never,
      keyStore: {} as never
    } as never);
    await svc.runLogsRetentionSweep();
    expect(pruneOldSessionLogs).toHaveBeenCalledWith(30);
  });
});
