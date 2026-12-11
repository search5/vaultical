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
  describe("MCP server services", () => {
    const build = () => {
      const createCredential = vi.fn().mockImplementation(async (data: Record<string, unknown>) => ({
        id: "cred-1",
        ...data,
        createdAt: new Date(),
        updatedAt: new Date()
      }));
      const svc = agentVaultCeServiceFactory({
        agentVaultCeDAL: { createCredential } as never,
        kmsDataKeyService: {
          createCipherPairWithDataKey: vi.fn().mockResolvedValue({
            encryptor: ({ plainText }: { plainText: Buffer }) => ({ cipherTextBlob: plainText })
          })
        },
        orgPermissionService: {
          getOrgPermission: vi.fn().mockResolvedValue({ can: () => true, assert: () => undefined })
        } as never,
        keyStore: {} as never
      } as never);
      return { svc, createCredential };
    };
    const actor = { org: { id: "org-1" }, principal: { type: "user", id: "user-1" } } as never;
    const base = {
      name: "Docs MCP",
      slug: "docs-mcp",
      authType: "bearer_token" as const,
      payload: { token: "t" },
      serviceType: "mcp" as const,
      baseUrl: "https://mcp.example.com/mcp",
      transport: "streamable-http" as const
    };

    it("derives the covered host from the server URL and stores the tool allow list", async () => {
      const { svc, createCredential } = build();
      await svc.createCredential(actor, "proj-1", { ...base, allowedTools: ["read"] });
      expect(createCredential).toHaveBeenCalledWith(
        expect.objectContaining({
          serviceType: "mcp",
          transport: "streamable-http",
          allowedHosts: ["mcp.example.com"],
          allowedTools: ["read"],
          allowedMethods: ["POST", "GET", "DELETE"]
        })
      );
    });

    it("refuses a non-https server URL and a custom header that carries the credential", async () => {
      const { svc } = build();
      await expect(
        svc.createCredential(actor, "proj-1", { ...base, baseUrl: "http://mcp.example.com/mcp" })
      ).rejects.toThrow(/https/);
      await expect(
        svc.createCredential(actor, "proj-1", {
          ...base,
          authType: "custom_headers",
          payload: { customHeaders: { "X-Org": "1" }, headerName: "Authorization" },
          allowedTools: null
        })
      ).resolves.toBeDefined();
      await expect(
        svc.createCredential(actor, "proj-1", {
          ...base,
          payload: { token: "t", headerName: "X-Auth", customHeaders: { "x-auth": "1" } }
        })
      ).rejects.toThrow(/not allowed/);
    });

    it("requires a transport for an MCP service and refuses allowed tools on an HTTP service", async () => {
      const { svc } = build();
      await expect(svc.createCredential(actor, "proj-1", { ...base, transport: undefined })).rejects.toThrow(
        /transport/
      );
      await expect(
        svc.createCredential(actor, "proj-1", {
          name: "x",
          slug: "x",
          authType: "bearer_token",
          payload: { token: "t" },
          allowedTools: ["read"]
        })
      ).rejects.toThrow(/MCP/);
    });
  });
  it("refuses a bundle that holds an MCP service and another service on the same host", async () => {
    const createAccessBundle = vi.fn().mockResolvedValue({ id: "b1" });
    const svc = agentVaultCeServiceFactory({
      agentVaultCeDAL: {
        createAccessBundle,
        listCredentials: vi.fn().mockResolvedValue([
          { id: "c1", name: "Docs", serviceType: "mcp", allowedHosts: ["mcp.example.com"] },
          { id: "c2", name: "API", serviceType: "http", allowedHosts: ["mcp.example.com"] }
        ])
      } as never,
      kmsDataKeyService: {} as never,
      orgPermissionService: {
        getOrgPermission: vi.fn().mockResolvedValue({ can: () => true, assert: () => undefined })
      } as never,
      keyStore: {} as never
    } as never);
    const actor = { org: { id: "org-1" }, principal: { type: "user", id: "user-1" } } as never;

    await expect(
      svc.createAccessBundle(actor, "proj-1", { name: "b", rules: [{ credentialId: "c1" }, { credentialId: "c2" }] })
    ).rejects.toThrow(/both cover the host 'mcp.example.com'/);
    expect(createAccessBundle).not.toHaveBeenCalled();
    await expect(svc.createAccessBundle(actor, "proj-1", { name: "b", rules: [{ credentialId: "c1" }] })).resolves.toBeDefined();
  });
  it("pages session logs with a cursor and hides the probe row", async () => {
    const t = (n: number) => new Date(Date.UTC(2026, 11, 11, 10, n));
    const listSessionLogsPage = vi.fn().mockResolvedValue([
      { id: "3", createdAt: t(3) },
      { id: "2", createdAt: t(2) },
      { id: "1", createdAt: t(1) }
    ]);
    const svc = agentVaultCeServiceFactory({
      agentVaultCeDAL: { listSessionLogsPage } as never,
      kmsDataKeyService: {} as never,
      orgPermissionService: {
        getOrgPermission: vi.fn().mockResolvedValue({ can: () => true, assert: () => undefined })
      } as never,
      keyStore: {} as never
    } as never);
    const actor = { org: { id: "org-1" }, principal: { type: "user", id: "user-1" } } as never;

    const first = await svc.listSessionLogs(actor, "proj-1", { limit: 2 });
    expect(first.logs.map((l: { id: string }) => l.id)).toEqual(["3", "2"]);
    expect(first.nextCursor).toBeTruthy();

    await svc.listSessionLogs(actor, "proj-1", { limit: 2, cursor: first.nextCursor as string });
    expect(listSessionLogsPage).toHaveBeenLastCalledWith("proj-1", {
      limit: 2,
      after: { createdAt: t(2), id: "2" }
    });
    await expect(svc.listSessionLogs(actor, "proj-1", { cursor: "garbage" })).rejects.toThrow(/cursor/i);
  });
  describe("webhook hook signing secret", () => {
    const build = () => {
      const createHook = vi.fn().mockImplementation(async (d: Record<string, unknown>) => ({ id: "h1", ...d }));
      const updateHook = vi.fn().mockImplementation(async (_p: string, _id: string, d: Record<string, unknown>) => ({
        id: "h1",
        name: "gate",
        config: {},
        ...d
      }));
      const svc = agentVaultCeServiceFactory({
        agentVaultCeDAL: {
          createHook,
          updateHook,
          listHooks: vi.fn().mockResolvedValue([
            { id: "h1", config: { url: "https://x.example.com/h", encryptedSigningSecret: "AAAA" } },
            { id: "h2", config: { url: "https://x.example.com/h", signingSecret: "plain" } }
          ])
        } as never,
        kmsDataKeyService: {
          createCipherPairWithDataKey: vi.fn().mockResolvedValue({
            encryptor: ({ plainText }: { plainText: Buffer }) => ({
              cipherTextBlob: Buffer.from(`enc:${plainText.toString("utf8")}`)
            })
          })
        },
        orgPermissionService: {
          getOrgPermission: vi.fn().mockResolvedValue({ can: () => true, assert: () => undefined })
        } as never,
        keyStore: {} as never
      } as never);
      return { svc, createHook, updateHook };
    };
    const actor = { org: { id: "org-1" }, principal: { type: "user", id: "user-1" } } as never;

    it("stores the secret encrypted and never returns it", async () => {
      const { svc, createHook } = build();
      const hook = await svc.createHook(actor, "proj-1", {
        name: "gate",
        stage: "pre",
        hookType: "webhook",
        config: { url: "https://x.example.com/h", signingSecret: "whsec_PLAIN" }
      });
      const stored = createHook.mock.calls[0][0].config as Record<string, unknown>;
      expect(stored.signingSecret).toBeUndefined();
      expect(typeof stored.encryptedSigningSecret).toBe("string");
      expect(JSON.stringify(stored)).not.toContain("whsec_PLAIN");
      expect(JSON.stringify(hook)).not.toContain("encryptedSigningSecret");
      expect(hook.config).toMatchObject({ url: "https://x.example.com/h", hasSigningSecret: true });
    });

    it("keeps the stored secret when an update leaves it out", async () => {
      const { svc, updateHook } = build();
      await svc.updateHook(actor, "proj-1", "h1", { config: { url: "https://x.example.com/other" } });
      expect(updateHook.mock.calls[0][2].config).toEqual({
        url: "https://x.example.com/other",
        encryptedSigningSecret: "AAAA"
      });
    });

    it("hides secrets in the hook list, including legacy plaintext ones", async () => {
      const { svc } = build();
      const hooks = await svc.listHooks(actor, "proj-1");
      expect(JSON.stringify(hooks)).not.toMatch(/plain|AAAA|encryptedSigningSecret|"signingSecret"/);
      expect(hooks.map((h: { config: Record<string, unknown> }) => h.config.hasSigningSecret)).toEqual([true, true]);
    });
  });
});
