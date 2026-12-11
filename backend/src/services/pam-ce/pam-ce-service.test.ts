import { describe, expect, it, vi } from "vitest";

import { TActorContext } from "@app/domains/lib/actor-context";

import { TPamCeDALFactory } from "./pam-ce-dal";
import { pamCeServiceFactory } from "./pam-ce-service";
import { TPamAccountRow, TPamResourceRow, TPamSessionRow } from "./pam-ce-types";

const makeActor = (userId = "user-admin", orgId = "org-1"): TActorContext =>
  ({
    principal: { type: "user", id: userId },
    org: { id: orgId }
  }) as unknown as TActorContext;

const makeKms = () => ({
  createCipherPairWithDataKey: vi.fn().mockResolvedValue({
    encryptor: ({ plainText }: { plainText: Buffer }) => ({
      cipherTextBlob: Buffer.concat([Buffer.from("ENC:"), plainText])
    }),
    decryptor: ({ cipherTextBlob }: { cipherTextBlob: Buffer }) =>
      Buffer.from(cipherTextBlob.toString("utf8").replace(/^ENC:/, ""), "utf8")
  })
});

const makeKeyStore = () => {
  const map = new Map<string, string>();
  return {
    setItemWithExpiry: vi.fn(async (k: string, _ttl: string | number, v: string | number | Buffer) => {
      map.set(k, String(v));
      return "OK" as const;
    }),
    getItemPrimary: vi.fn(async (k: string) => map.get(k) ?? null),
    deleteItem: vi.fn(async (k: string) => {
      map.delete(k);
      return 1;
    })
  };
};

const makePerm = (allowed = true) => ({
  getOrgPermission: vi.fn().mockResolvedValue({
    can: vi.fn().mockReturnValue(allowed)
  })
});

const now = new Date("2026-12-09T00:00:00.000Z");

const baseResource: TPamResourceRow = {
  id: "res-1",
  orgId: "org-1",
  folderId: null,
  name: "Prod Postgres",
  resourceType: "postgres",
  host: "db.internal",
  port: 5432,
  connectionConfig: { database: "app" },
  caCert: null,
  tlsRejectUnauthorized: true,
  healthStatus: "unknown",
  healthMessage: null,
  lastCheckedAt: null,
  createdAt: now,
  updatedAt: now
};

const baseAccount: TPamAccountRow = {
  id: "acc-1",
  orgId: "org-1",
  resourceId: "res-1",
  name: "Read-Only DBA",
  username: "dba_ro",
  authType: "password",
  encryptedCredentials: Buffer.from('ENC:{"password":"secret"}', "utf8"),
  rotationEnabled: true,
  rotationIntervalDays: 30,
  lastRotatedAt: null,
  nextRotationAt: null,
  requireApproval: true,
  maxSessionTtlMinutes: 60,
  policyConfig: { blockDropDatabase: true },
  createdAt: now,
  updatedAt: now
};

vi.mock("@app/lib/logger", () => ({ logger: { warn: vi.fn(), error: vi.fn(), info: vi.fn() } }));

describe("pam-ce-service", () => {
  it("encrypts account credentials and hides ciphertext from public response", async () => {
    const dal = {
      findResourceById: vi.fn().mockResolvedValue(baseResource),
      createAccount: vi.fn(async (data: Partial<TPamAccountRow>) => ({ ...baseAccount, ...data }))
    } as unknown as TPamCeDALFactory;

    const svc = pamCeServiceFactory({
      pamCeDAL: dal,
      pamApproval: { findActiveGrant: vi.fn() },
      orgPermissionService: makePerm(true),
      kmsDataKeyService: makeKms(),
      keyStore: makeKeyStore(),
      objectStorage: { at: vi.fn() } as never
    });

    const created = await svc.createAccount(makeActor(), {
      resourceId: "res-1",
      name: "DBA",
      username: "dba",
      credentials: { password: "InitialPassword123!" }
    });
    expect(created.hasCredentials).toBe(true);
    expect("encryptedCredentials" in created).toBe(false);
  });

  it("enforces device posture and JIT approval before issuing session ticket", async () => {
    const sessionRow: TPamSessionRow = {
      id: "sess-1",
      orgId: "org-1",
      accountId: "acc-1",
      userId: "user-admin",
      accessRequestId: "req-1",
      protocol: "postgres",
      status: "active",
      clientIp: "127.0.0.1",
      startedAt: now,
      endedAt: null,
      expiresAt: new Date(Date.now() + 3_600_000),
      terminatedByUserId: null
    };

    const dal = {
      findAccountById: vi.fn().mockResolvedValue(baseAccount),
      findResourceById: vi.fn().mockResolvedValue(baseResource),
      listDevicePosturePolicies: vi.fn().mockResolvedValue([
        {
          id: "pol-1",
          orgId: "org-1",
          name: "Encryption Required",
          isActive: true,
          rules: { requireDiskEncryption: true },
          createdAt: now,
          updatedAt: now
        }
      ]),
      createSession: vi.fn().mockResolvedValue(sessionRow),
      createSessionActivity: vi.fn().mockResolvedValue({})
    } as unknown as TPamCeDALFactory;

    const onPostureChecked = vi.fn().mockResolvedValue(undefined);
    const findActiveGrant = vi
      .fn()
      .mockResolvedValueOnce(null)
      .mockResolvedValueOnce({ requestId: "req-1", expiresAt: new Date(Date.now() + 1_800_000) });
    const svc = pamCeServiceFactory({
      pamCeDAL: dal,
      pamApproval: { findActiveGrant },
      orgPermissionService: makePerm(true),
      kmsDataKeyService: makeKms(),
      keyStore: makeKeyStore(),
      objectStorage: { at: vi.fn() } as never,
      onPostureChecked
    });

    // Fails posture check
    await expect(
      svc.issueSessionTicket(makeActor(), "acc-1", {
        clientIp: "127.0.0.1",
        devicePosture: { diskEncrypted: false }
      })
    ).rejects.toThrow("Device posture check failed");

    expect(onPostureChecked).toHaveBeenLastCalledWith(
      expect.objectContaining({ actor: expect.anything(), accountId: "acc-1", compliant: false, failedChecks: [expect.stringContaining("Encryption Required")] })
    );

    // Passes posture but missing JIT approval grant
    await expect(
      svc.issueSessionTicket(makeActor(), "acc-1", {
        clientIp: "127.0.0.1",
        devicePosture: { diskEncrypted: true }
      })
    ).rejects.toThrow("requires an approved JIT access request");

    // Passes both posture and JIT grant
    const ticketRes = await svc.issueSessionTicket(makeActor(), "acc-1", {
      clientIp: "127.0.0.1",
      devicePosture: { diskEncrypted: true }
    });
    expect(onPostureChecked).toHaveBeenLastCalledWith(expect.objectContaining({ compliant: true, failedChecks: [] }));
    expect(ticketRes.ticket.startsWith("pam_tkt_")).toBe(true);
    expect(ticketRes.session.id).toBe("sess-1");

    // One-time ticket consumption
    const consumed = await svc.consumeSessionTicket(ticketRes.ticket);
    expect(consumed.sessionId).toBe("sess-1");
    await expect(svc.consumeSessionTicket(ticketRes.ticket)).rejects.toThrow("Invalid or expired");
  });

  it("blocks dangerous SQL and logs blocked activity without touching target DB", async () => {
    const createSessionActivity = vi.fn().mockResolvedValue({});
    const dal = {
      findSessionById: vi.fn().mockResolvedValue({
        id: "sess-1",
        orgId: "org-1",
        accountId: "acc-1",
        userId: "user-admin",
        accessRequestId: null,
        protocol: "postgres",
        status: "active",
        clientIp: "127.0.0.1",
        startedAt: now,
        endedAt: null,
        expiresAt: new Date(Date.now() + 600_000),
        terminatedByUserId: null
      }),
      findAccountById: vi.fn().mockResolvedValue(baseAccount),
      findResourceById: vi.fn().mockResolvedValue(baseResource),
      createSessionActivity
    } as unknown as TPamCeDALFactory;

    const svc = pamCeServiceFactory({
      pamCeDAL: dal,
      pamApproval: { findActiveGrant: vi.fn() },
      orgPermissionService: makePerm(true),
      kmsDataKeyService: makeKms(),
      keyStore: makeKeyStore(),
      objectStorage: { at: vi.fn() } as never
    });

    await expect(svc.executeSessionSql(makeActor(), "sess-1", "DROP DATABASE prod;")).rejects.toThrow(
      "blocked by PAM account policy"
    );
    expect(createSessionActivity).toHaveBeenCalledWith(
      expect.objectContaining({ eventType: "sql_blocked", blocked: true })
    );
  });

  it("saves and decrypts encrypted session recordings in the database when the org has no object storage", async () => {
    let savedRow: Record<string, unknown> | null = null;
    const dal = {
      findSessionById: vi.fn().mockResolvedValue({ id: "sess-1", orgId: "org-1" }),
      createSessionRecording: vi.fn(async (data: Record<string, unknown>) => {
        savedRow = { ...data, createdAt: now };
        return savedRow;
      }),
      findLatestSessionRecording: vi.fn(async () => savedRow),
      getRecordingSettings: vi.fn(async () => null)
    } as unknown as TPamCeDALFactory;

    const svc = pamCeServiceFactory({
      pamCeDAL: dal,
      pamApproval: { findActiveGrant: vi.fn() },
      orgPermissionService: makePerm(true),
      kmsDataKeyService: makeKms(),
      keyStore: makeKeyStore(),
      objectStorage: { at: vi.fn() } as never
    });

    const stored = await svc.saveSessionRecording(makeActor(), "sess-1", {
      format: "asciicast-v2",
      content: '{"version":2,"width":120,"height":36}\n[0.1,"o","$ id\\r\\n"]\n',
      durationMs: 1200
    });
    expect(stored.storageBackend).toBe("db");

    const loaded = await svc.getSessionRecording(makeActor(), "sess-1");
    expect(loaded.content).toContain('"version":2');
    expect(loaded.content).toContain("$ id");
  });

  it("stores a recording in the org's object storage and reads it back by key", async () => {
    let savedRow: Record<string, unknown> | null = null;
    const store = new Map<string, Buffer>();
    const dal = {
      findSessionById: vi.fn().mockResolvedValue({ id: "sess-1", orgId: "org-1" }),
      createSessionRecording: vi.fn(async (data: Record<string, unknown>) => {
        savedRow = { ...data, orgId: "org-1", createdAt: now };
        return savedRow;
      }),
      findLatestSessionRecording: vi.fn(async () => savedRow),
      getRecordingSettings: vi.fn(async () => ({
        recordingStorageBackend: "object-storage",
        recordingStorageType: "default",
        recordingRetentionDays: 30
      }))
    } as unknown as TPamCeDALFactory;
    const folder = {
      put: vi.fn(async ({ name, body }: { name: string; body: Buffer }) => {
        store.set(`f/${name}`, body);
        return { key: `f/${name}` };
      }),
      get: vi.fn(async (key: string) => store.get(key) as Buffer)
    };
    const objectStorage = {
      at: vi.fn(() => ({ forOrg: async () => ({ namespace: () => ({ folder: () => folder }) }) }))
    };

    const svc = pamCeServiceFactory({
      pamCeDAL: dal,
      pamApproval: { findActiveGrant: vi.fn() },
      orgPermissionService: makePerm(true),
      kmsDataKeyService: makeKms(),
      keyStore: makeKeyStore(),
      objectStorage: objectStorage as never
    });

    const stored = await svc.saveSessionRecording(makeActor(), "sess-1", {
      format: "asciicast-v2",
      content: "recorded output",
      durationMs: 10
    });
    expect(stored.storageBackend).toBe("object-storage");
    expect(store.size).toBe(1);
    expect((await svc.getSessionRecording(makeActor(), "sess-1")).content).toBe("recorded output");
  });
  describe("runSessionTtlEnforcer", () => {
    const build = (onSessionEnded?: ReturnType<typeof vi.fn>) => {
      const dal = {
        expireStaleSessions: vi.fn().mockResolvedValue([
          { id: "s1", orgId: "org-1", accountId: "acc-1" },
          { id: "s2", orgId: "org-2", accountId: "acc-2" }
        ]),
        findAccountById: vi.fn().mockImplementation(async (_org: string, id: string) =>
          id === "acc-1" ? { id, name: "DBA" } : null
        )
      } as unknown as TPamCeDALFactory;
      const svc = pamCeServiceFactory({
        pamCeDAL: dal,
        pamApproval: { findActiveGrant: vi.fn() },
        orgPermissionService: makePerm(true),
        kmsDataKeyService: makeKms(),
        keyStore: makeKeyStore(),
        objectStorage: { at: vi.fn() } as never,
        onSessionEnded
      });
      return svc;
    };

    it("reports each session it expired with the account name", async () => {
      const onSessionEnded = vi.fn().mockResolvedValue(undefined);
      const count = await build(onSessionEnded).runSessionTtlEnforcer();
      expect(count).toBe(2);
      expect(onSessionEnded).toHaveBeenCalledWith({ orgId: "org-1", sessionId: "s1", accountId: "acc-1", accountName: "DBA" });
      expect(onSessionEnded).toHaveBeenCalledWith({
        orgId: "org-2",
        sessionId: "s2",
        accountId: "acc-2",
        accountName: "(deleted account)"
      });
    });

    it("keeps going when reporting one session fails", async () => {
      const onSessionEnded = vi.fn().mockRejectedValueOnce(new Error("audit down")).mockResolvedValue(undefined);
      await expect(build(onSessionEnded).runSessionTtlEnforcer()).resolves.toBe(2);
      expect(onSessionEnded).toHaveBeenCalledTimes(2);
    });
  });
});
