import http from "node:http";
import { AddressInfo } from "node:net";

import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { RateLimitError } from "@app/lib/errors";

import { agentVaultCeServiceFactory } from "./agent-vault-ce-service";

let upstream: http.Server;
let port = 0;
const upstreamHits: Array<{ url: string; headers: http.IncomingHttpHeaders; body: string }> = [];
const logs: Array<Record<string, unknown>> = [];

const buildService = (overrides: {
  cred?: Record<string, unknown>;
  hooks?: Array<Record<string, unknown>>;
  avApproval?: Record<string, unknown>;
}) => {
  const session = {
    id: "sess-1",
    projectId: "proj-1",
    orgId: "org-1",
    actorType: "user",
    actorId: "user-1",
    bundleIds: [],
    delegationId: null,
    expiresAt: new Date(Date.now() + 3_600_000),
    revokedAt: null
  };
  const cred = {
    id: "cred-1",
    projectId: "proj-1",
    orgId: "org-1",
    slug: "svc",
    authType: "api_key_header",
    encryptedPayload: Buffer.from(`enc:${JSON.stringify({ apiKey: "REAL_KEY_123456", headerName: "X-API-Key" })}`),
    baseUrl: `http://127.0.0.1:${port}`,
    allowedHosts: ["127.0.0.1"],
    allowedMethods: ["*"],
    allowedPathPatterns: [],
    allowPrivateNetwork: true,
    ...overrides.cred
  };
  return agentVaultCeServiceFactory({
    agentVaultCeDAL: {
      findSessionByTokenHash: vi.fn().mockResolvedValue(session),
      findCredentialBySlug: vi.fn().mockResolvedValue(cred),
      listQuotas: vi.fn().mockResolvedValue([]),
      listHooks: vi.fn().mockResolvedValue(overrides.hooks ?? []),
      findPersonalValue: vi.fn().mockResolvedValue(null),
      findOAuthConnectionByCredentialId: vi.fn().mockResolvedValue(null),
      findAccessBundlesByIds: vi.fn().mockResolvedValue([]),
      createSessionLog: vi.fn().mockImplementation(async (d: Record<string, unknown>) => {
        logs.push(d);
      }),
      touchSessionLastUsed: vi.fn().mockResolvedValue(undefined),
      createUsageRecord: vi.fn().mockResolvedValue(undefined)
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
    orgPermissionService: {} as never,
    keyStore: {} as never,
    avApproval: (overrides.avApproval ?? { requestApproval: vi.fn(), consumeGrant: vi.fn() }) as never,
    describeActor: vi.fn().mockResolvedValue({ name: "Ada", email: "ada@example.com" })
  });
};

beforeAll(async () => {
  upstream = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      upstreamHits.push({ url: req.url ?? "", headers: req.headers, body: Buffer.concat(chunks).toString("utf8") });
      respond(req, res);
    });
  });
  const respond = (req: http.IncomingMessage, res: http.ServerResponse) => {
    if (req.url?.startsWith("/redirect")) {
      res.statusCode = 302;
      res.setHeader("Location", `http://127.0.0.1:${port}/landed`);
      res.end();
      return;
    }
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ ok: true }));
  };
  await new Promise<void>((resolve) => {
    upstream.listen(0, "127.0.0.1", resolve);
  });
  port = (upstream.address() as AddressInfo).port;
});

afterAll(() => {
  upstream.close();
});

beforeEach(() => {
  upstreamHits.length = 0;
  logs.length = 0;
});

describe("executeBrokeredRequest security", () => {
  it("S1: returns the 3xx as-is and never calls the redirect target", async () => {
    const svc = buildService({});
    const res = await svc.executeBrokeredRequest({ sessionToken: "t", credentialSlug: "svc", method: "GET", path: "/redirect" });
    expect(res.status).toBe(302);
    expect(upstreamHits.map((h) => h.url)).toEqual(["/redirect"]);
  });

  it("S3: the upstream receives exactly one injected key header and no hop-by-hop or cookie headers", async () => {
    const svc = buildService({});
    await svc.executeBrokeredRequest({
      sessionToken: "t",
      credentialSlug: "svc",
      method: "GET",
      path: "/echo",
      headers: { "x-api-key": "AGENT", Cookie: "a=b", "X-Forwarded-For": "1.1.1.1", "Proxy-Authorization": "Basic x" }
    });
    const { headers } = upstreamHits[0];
    expect(headers["x-api-key"]).toBe("REAL_KEY_123456");
    expect(headers.cookie).toBeUndefined();
    expect(headers["x-forwarded-for"]).toBeUndefined();
    expect(headers["proxy-authorization"]).toBeUndefined();
  });

  it("S5: an empty allowedHosts list denies the request", async () => {
    const svc = buildService({ cred: { allowedHosts: [] } });
    await expect(
      svc.executeBrokeredRequest({ sessionToken: "t", credentialSlug: "svc", method: "GET", path: "/x" })
    ).rejects.toThrow(/allowedHosts/);
    expect(upstreamHits).toHaveLength(0);
  });

  it("S7: the session log keeps neither the query string nor the injected key", async () => {
    const svc = buildService({
      cred: {
        authType: "query_param",
        encryptedPayload: Buffer.from(`enc:${JSON.stringify({ apiKey: "QUERY_SECRET_999", queryParamName: "api_key" })}`)
      }
    });
    await svc.executeBrokeredRequest({ sessionToken: "t", credentialSlug: "svc", method: "GET", path: "/v1/x?user=1" });
    expect(upstreamHits[0].url).toContain("api_key=QUERY_SECRET_999");
    expect(JSON.stringify(logs)).not.toContain("QUERY_SECRET_999");
    expect(String(logs[0].targetUrl)).toBe(`http://127.0.0.1:${port}/v1/x`);
  });

  it("S4: a webhook hook with a non-https URL blocks the request (fail-closed)", async () => {
    const svc = buildService({
      hooks: [
        {
          id: "h1",
          projectId: "proj-1",
          name: "gate",
          stage: "pre",
          hookType: "webhook",
          config: { url: `http://127.0.0.1:${port}/hook` },
          isActive: true,
          priority: 1
        }
      ]
    });
    await expect(
      svc.executeBrokeredRequest({ sessionToken: "t", credentialSlug: "svc", method: "POST", path: "/x", body: "{}" })
    ).rejects.toThrow(/hook/i);
    expect(upstreamHits).toHaveLength(0);
  });

  it("S10: repeated invalid session tokens from one IP are throttled with a retry hint", async () => {
    const svc = agentVaultCeServiceFactory({
      agentVaultCeDAL: { findSessionByTokenHash: vi.fn().mockResolvedValue(null) } as never,
      kmsDataKeyService: {} as never,
      orgPermissionService: {} as never,
      keyStore: {} as never,
    avApproval: { requestApproval: vi.fn(), consumeGrant: vi.fn() } as never,
    describeActor: vi.fn().mockResolvedValue({ name: "Ada", email: "ada@example.com" })
    });
    let last: unknown;
    for (let i = 0; i < 51; i += 1) {
      // eslint-disable-next-line no-await-in-loop
      last = await svc
        .executeBrokeredRequest({ sessionToken: `bad-${i}`, credentialSlug: "svc", method: "GET", path: "/", clientIp: "9.9.9.9" })
        .catch((e: unknown) => e);
    }
    expect(last).toBeInstanceOf(RateLimitError);
    expect((last as RateLimitError).retryAfterSeconds).toBeGreaterThan(0);
  });
});

describe("MCP service tool allow list", () => {
  const toolCall = (name: string) => JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name } });
  const mcpCred = { serviceType: "mcp", transport: "streamable-http", allowedTools: ["read"] };

  it("forwards a tool call that is on the allow list", async () => {
    const svc = buildService({ cred: mcpCred });
    const res = await svc.executeBrokeredRequest({
      sessionToken: "t",
      credentialSlug: "svc",
      method: "POST",
      path: "/mcp",
      body: toolCall("read")
    });
    expect(res.status).toBe(200);
    expect(upstreamHits).toHaveLength(1);
    expect(logs[0]).toMatchObject({ serviceType: "mcp", mcp: [{ tool: "read" }] });
  });

  it("rejects a tool outside the list before the upstream is called and logs the denial", async () => {
    const svc = buildService({ cred: mcpCred });
    await expect(
      svc.executeBrokeredRequest({
        sessionToken: "t",
        credentialSlug: "svc",
        method: "POST",
        path: "/mcp",
        body: toolCall("write")
      })
    ).rejects.toThrow(/'write' is not in the allowed tools/);
    expect(upstreamHits).toHaveLength(0);
    expect(logs[0]).toMatchObject({ decision: "blocked", serviceType: "mcp" });
  });

  it("rejects the whole batch when one call is outside the list", async () => {
    const svc = buildService({ cred: mcpCred });
    await expect(
      svc.executeBrokeredRequest({
        sessionToken: "t",
        credentialSlug: "svc",
        method: "POST",
        path: "/mcp",
        body: `[${toolCall("read")},${toolCall("write")}]`
      })
    ).rejects.toThrow(/not in the allowed tools/);
    expect(upstreamHits).toHaveLength(0);
  });

  it("does not inspect the body of a plain HTTP service", async () => {
    const svc = buildService({ cred: { serviceType: "http", allowedTools: null } });
    await svc.executeBrokeredRequest({
      sessionToken: "t",
      credentialSlug: "svc",
      method: "POST",
      path: "/x",
      body: toolCall("write")
    });
    expect(upstreamHits).toHaveLength(1);
  });
});

describe("executeSkillByName template substitution (S8)", () => {
  const skillSvc = (skill: Record<string, unknown>, apiKey = "KEY_ABCDEF") => {
    const execDAL = {
      findSessionByTokenHash: vi.fn().mockResolvedValue({
        id: "sess-1",
        projectId: "proj-1",
        orgId: "org-1",
        actorType: "user",
        actorId: "user-1",
        bundleIds: [],
        delegationId: null,
        expiresAt: new Date(Date.now() + 3_600_000),
        revokedAt: null
      }),
      findSkillByName: vi.fn().mockResolvedValue({
        name: "s",
        requireApproval: false,
        credentialId: "cred-1",
        method: "POST",
        inputSchema: {},
        ...skill
      }),
      findCredentialById: vi.fn().mockResolvedValue({
        id: "cred-1",
        projectId: "proj-1",
        orgId: "org-1",
        slug: "svc",
        authType: "api_key_header",
        encryptedPayload: Buffer.from(`enc:${JSON.stringify({ apiKey, headerName: "X-API-Key" })}`),
        baseUrl: `http://127.0.0.1:${port}`,
        allowedHosts: ["127.0.0.1"],
        allowedMethods: ["*"],
        allowedPathPatterns: [],
        allowPrivateNetwork: true
      }),
      findCredentialBySlug: vi.fn().mockResolvedValue({
        id: "cred-1",
        projectId: "proj-1",
        orgId: "org-1",
        slug: "svc",
        authType: "api_key_header",
        encryptedPayload: Buffer.from(`enc:${JSON.stringify({ apiKey, headerName: "X-API-Key" })}`),
        baseUrl: `http://127.0.0.1:${port}`,
        allowedHosts: ["127.0.0.1"],
        allowedMethods: ["*"],
        allowedPathPatterns: [],
        allowPrivateNetwork: true
      }),
      findPersonalValue: vi.fn().mockResolvedValue(null),
      listVariables: vi.fn().mockResolvedValue([{ key: "region", value: "eu/west" }]),
      listQuotas: vi.fn().mockResolvedValue([]),
      listHooks: vi.fn().mockResolvedValue([]),
      findOAuthConnectionByCredentialId: vi.fn().mockResolvedValue(null),
      findAccessBundlesByIds: vi.fn().mockResolvedValue([]),
      createSessionLog: vi.fn().mockResolvedValue(undefined),
      touchSessionLastUsed: vi.fn().mockResolvedValue(undefined),
      createUsageRecord: vi.fn().mockResolvedValue(undefined)
    };
    return agentVaultCeServiceFactory({
      agentVaultCeDAL: execDAL as never,
      kmsDataKeyService: {
        createCipherPairWithDataKey: vi.fn().mockResolvedValue({
          encryptor: ({ plainText }: { plainText: Buffer }) => ({ cipherTextBlob: Buffer.from(`enc:${plainText.toString("utf8")}`) }),
          decryptor: ({ cipherTextBlob }: { cipherTextBlob: Buffer }) =>
            Buffer.from(cipherTextBlob.toString("utf8").replace(/^enc:/, ""))
        })
      },
      orgPermissionService: {} as never,
      keyStore: {} as never,
    avApproval: { requestApproval: vi.fn(), consumeGrant: vi.fn() } as never,
    describeActor: vi.fn().mockResolvedValue({ name: "Ada", email: "ada@example.com" })
    });
  };

  it("percent-encodes path substitutions", async () => {
    const svc = skillSvc({ pathTemplate: "/r/{{var.region}}/{{args.id}}" });
    await svc.executeSkillByName({ sessionToken: "t", skillName: "s", args: { id: "a?b#c" } });
    expect(upstreamHits[0].url).toBe("/r/eu%2Fwest/a%3Fb%23c");
  });

  it("JSON-escapes body substitutions so an argument cannot break out of the JSON string", async () => {
    const svc = skillSvc({ pathTemplate: "/j" });
    await svc.executeSkillByName({
      sessionToken: "t",
      skillName: "s",
      args: { note: 'x","admin":true,"y":"' },
      bodyTemplate: '{"note":"{{args.note}}"}'
    });
    expect(upstreamHits).toHaveLength(1);
    expect(JSON.parse(upstreamHits[0].body)).toEqual({ note: 'x","admin":true,"y":"' });
  });

  it("rejects an unknown placeholder instead of substituting an empty string", async () => {
    const svc = skillSvc({ pathTemplate: "/r/{{var.nope}}" });
    await expect(svc.executeSkillByName({ sessionToken: "t", skillName: "s" })).rejects.toThrow(/nope/);
    expect(upstreamHits).toHaveLength(0);
  });
});

describe("approval hook", () => {
  const approvalHook = {
    id: "6f1c2a8e-3b4d-4e5f-8a9b-0c1d2e3f4a5b",
    projectId: "proj-1",
    name: "Needs approval",
    stage: "pre",
    hookType: "approval",
    config: {},
    isActive: true,
    priority: 1
  };

  it("answers 202 with the approval request and never calls the upstream", async () => {
    const requestApproval = vi.fn().mockResolvedValue({ requestId: "req-1" });
    const svc = buildService({ hooks: [approvalHook], avApproval: { requestApproval, consumeGrant: vi.fn() } });
    const res = await svc.executeBrokeredRequest({ sessionToken: "t", credentialSlug: "svc", method: "POST", path: "/pay", body: "{}" });
    expect(res.status).toBe(202);
    expect(JSON.parse(res.body)).toMatchObject({ status: "pending_approval", approvalRequestId: "req-1" });
    expect(upstreamHits).toHaveLength(0);
    const [call] = requestApproval.mock.calls[0] as [{ projectId: string; session: { actorType: string; actorId: string } }];
    expect(call.projectId).toBe("proj-1");
    expect(call.session).toMatchObject({ actorType: "user", actorId: "user-1" });
    expect(logs[0]).toMatchObject({ decision: "pending_approval" });
  });

  it("forwards the request once the approval id matches a live grant", async () => {
    const consumeGrant = vi.fn().mockResolvedValue(true);
    const svc = buildService({ hooks: [approvalHook], avApproval: { requestApproval: vi.fn(), consumeGrant } });
    const res = await svc.executeBrokeredRequest({
      sessionToken: "t",
      credentialSlug: "svc",
      method: "POST",
      path: "/pay",
      body: "{}",
      approvalId: "req-1"
    });
    expect(res.status).toBe(200);
    expect(upstreamHits).toHaveLength(1);
    expect(consumeGrant).toHaveBeenCalledWith(expect.objectContaining({ projectId: "proj-1", requestId: "req-1" }));
  });

  it("refuses an approval id that has no usable grant", async () => {
    const svc = buildService({
      hooks: [approvalHook],
      avApproval: { requestApproval: vi.fn(), consumeGrant: vi.fn().mockResolvedValue(false) }
    });
    await expect(
      svc.executeBrokeredRequest({ sessionToken: "t", credentialSlug: "svc", method: "POST", path: "/pay", approvalId: "req-1" })
    ).rejects.toThrow("not granted yet");
    expect(upstreamHits).toHaveLength(0);
  });
});
