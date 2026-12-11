import { z } from "zod";

import { AuthMode } from "@app/lib/auth/actor-types";
import { BadRequestError } from "@app/lib/errors";
import { readLimit, writeLimit } from "@app/server/config/rateLimiter";
import { verifyAuth } from "@app/server/plugins/auth/verify-auth";

const AuthTypeSchema = z.enum([
  "api_key_header",
  "bearer_token",
  "basic_auth",
  "query_param",
  "custom_headers",
  "oauth2_client_credentials"
]);

const CredentialPayloadSchema = z.object({
  apiKey: z.string().max(4096).optional(),
  headerName: z.string().max(128).optional(),
  token: z.string().max(8192).optional(),
  username: z.string().max(256).optional(),
  password: z.string().max(4096).optional(),
  queryParamName: z.string().max(128).optional(),
  customHeaders: z.record(z.string().max(4096)).optional(),
  clientId: z.string().max(256).optional(),
  clientSecret: z.string().max(4096).optional(),
  tokenUrl: z.string().max(512).optional()
});

const extractBearerSessionToken = (authHeader?: string): string => {
  if (!authHeader) return "";
  const trimmed = authHeader.trim();
  if (trimmed.toLowerCase().startsWith("bearer ")) return trimmed.slice(7).trim();
  return trimmed;
};

const getApprovalId = (header: string | string[] | undefined) => {
  const value = Array.isArray(header) ? header[0] : header;
  if (!value) return undefined;
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value.trim())) {
    throw new BadRequestError({ message: "X-Agent-Vault-Approval-Id must be an approval request ID." });
  }
  return value.trim();
};

const registerAgentVaultRoutes = async (
  server: FastifyZodProvider,
  opts: { authModes: AuthMode[]; versionTag: "V1" | "V4"; hide: boolean }
) => {
  const { authModes, versionTag, hide } = opts;
  const auth = verifyAuth(authModes);

  // Credentials
  server.route({
    method: "GET",
    url: "/projects/:projectId/credentials",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceAvListCredentials${versionTag}`,
      params: z.object({ projectId: z.string().min(1) })
    },
    onRequest: auth,
    handler: async (req) => ({
      credentials: await server.services.agentVaultCe.listCredentials(
        req.actor,
        req.params.projectId
      )
    })
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/credentials",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvCreateCredential${versionTag}`,
      params: z.object({ projectId: z.string().min(1) }),
      body: z.object({
        name: z.string().trim().min(1).max(128),
        slug: z.string().trim().min(1).max(128),
        authType: AuthTypeSchema,
        payload: CredentialPayloadSchema,
        baseUrl: z.string().max(512).nullable().optional(),
        allowedHosts: z.array(z.string().max(256)).max(50).optional(),
        allowedMethods: z.array(z.string().max(16)).max(16).optional(),
        allowedPathPatterns: z.array(z.string().max(256)).max(50).optional(),
        allowPrivateNetwork: z.boolean().optional(),
        serviceType: z.enum(["http", "mcp"]).optional(),
        transport: z.enum(["streamable-http", "sse"]).nullable().optional(),
        allowedTools: z.array(z.string().trim().min(1).max(256)).max(200).nullable().optional()
      })
    },
    onRequest: auth,
    handler: async (req) => ({
      credential: await server.services.agentVaultCe.createCredential(
        req.actor,
        req.params.projectId,
        req.body
      )
    })
  });

  server.route({
    method: "PATCH",
    url: "/projects/:projectId/credentials/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvUpdateCredential${versionTag}`,
      params: z.object({ projectId: z.string().min(1), id: z.string().uuid() }),
      body: z.object({
        name: z.string().trim().min(1).max(128).optional(),
        authType: AuthTypeSchema.optional(),
        payload: CredentialPayloadSchema.optional(),
        baseUrl: z.string().max(512).nullable().optional(),
        allowedHosts: z.array(z.string().max(256)).max(50).optional(),
        allowedMethods: z.array(z.string().max(16)).max(16).optional(),
        allowedPathPatterns: z.array(z.string().max(256)).max(50).optional(),
        allowPrivateNetwork: z.boolean().optional(),
        transport: z.enum(["streamable-http", "sse"]).nullable().optional(),
        allowedTools: z.array(z.string().trim().min(1).max(256)).max(200).nullable().optional()
      })
    },
    onRequest: auth,
    handler: async (req) => ({
      credential: await server.services.agentVaultCe.updateCredential(
        req.actor,
        req.params.projectId,
        req.params.id,
        req.body
      )
    })
  });

  server.route({
    method: "DELETE",
    url: "/projects/:projectId/credentials/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvDeleteCredential${versionTag}`,
      params: z.object({ projectId: z.string().min(1), id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.agentVaultCe.deleteCredential(req.actor, req.params.projectId, req.params.id)
  });

  server.route({
    method: "PUT",
    url: "/projects/:projectId/credentials/:id/personal-value",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvUpsertPersonalValue${versionTag}`,
      params: z.object({ projectId: z.string().min(1), id: z.string().uuid() }),
      body: z.object({ payload: CredentialPayloadSchema })
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.agentVaultCe.upsertPersonalValue(
        req.actor,
        req.params.projectId,
        req.params.id,
        req.body.payload
      )
  });

  server.route({
    method: "DELETE",
    url: "/projects/:projectId/credentials/:id/personal-value",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvDeletePersonalValue${versionTag}`,
      params: z.object({ projectId: z.string().min(1), id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.agentVaultCe.deletePersonalValue(
        req.actor,
        req.params.projectId,
        req.params.id
      )
  });

  // Sessions
  server.route({
    method: "GET",
    url: "/projects/:projectId/sessions",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceAvListSessions${versionTag}`,
      params: z.object({ projectId: z.string().min(1) })
    },
    onRequest: auth,
    handler: async (req) => ({
      sessions: await server.services.agentVaultCe.listSessions(req.actor, req.params.projectId)
    })
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/sessions",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvCreateSession${versionTag}`,
      params: z.object({ projectId: z.string().min(1) }),
      body: z.object({
        name: z.string().max(128).optional(),
        bundleIds: z.array(z.string().uuid()).max(20).optional(),
        delegationId: z.string().uuid().nullable().optional(),
        ttlMinutes: z.number().int().min(1).max(10080).optional()
      })
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.agentVaultCe.createSession(req.actor, req.params.projectId, req.body)
  });

  server.route({
    method: "DELETE",
    url: "/projects/:projectId/sessions/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvRevokeSession${versionTag}`,
      params: z.object({ projectId: z.string().min(1), id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.agentVaultCe.revokeSession(req.actor, req.params.projectId, req.params.id)
  });

  // Access Bundles
  server.route({
    method: "GET",
    url: "/projects/:projectId/access-bundles",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceAvListAccessBundles${versionTag}`,
      params: z.object({ projectId: z.string().min(1) })
    },
    onRequest: auth,
    handler: async (req) => ({
      accessBundles: await server.services.agentVaultCe.listAccessBundles(
        req.actor,
        req.params.projectId
      )
    })
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/access-bundles",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvCreateAccessBundle${versionTag}`,
      params: z.object({ projectId: z.string().min(1) }),
      body: z.object({
        name: z.string().trim().min(1).max(128),
        description: z.string().max(512).nullable().optional(),
        rules: z.array(
          z.object({
            credentialId: z.string().uuid(),
            methods: z.array(z.string().max(16)).optional(),
            pathPatterns: z.array(z.string().max(256)).optional()
          })
        )
      })
    },
    onRequest: auth,
    handler: async (req) => ({
      accessBundle: await server.services.agentVaultCe.createAccessBundle(
        req.actor,
        req.params.projectId,
        req.body
      )
    })
  });

  server.route({
    method: "PATCH",
    url: "/projects/:projectId/access-bundles/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvUpdateAccessBundle${versionTag}`,
      params: z.object({ projectId: z.string().min(1), id: z.string().uuid() }),
      body: z.object({
        name: z.string().trim().min(1).max(128).optional(),
        description: z.string().max(512).nullable().optional(),
        rules: z
          .array(
            z.object({
              credentialId: z.string().uuid(),
              methods: z.array(z.string()).optional(),
              pathPatterns: z.array(z.string()).optional()
            })
          )
          .optional()
      })
    },
    onRequest: auth,
    handler: async (req) => ({
      accessBundle: await server.services.agentVaultCe.updateAccessBundle(
        req.actor,
        req.params.projectId,
        req.params.id,
        req.body
      )
    })
  });

  server.route({
    method: "DELETE",
    url: "/projects/:projectId/access-bundles/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvDeleteAccessBundle${versionTag}`,
      params: z.object({ projectId: z.string().min(1), id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.agentVaultCe.deleteAccessBundle(
        req.actor,
        req.params.projectId,
        req.params.id
      )
  });

  // Delegations
  server.route({
    method: "GET",
    url: "/projects/:projectId/delegations",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceAvListDelegations${versionTag}`,
      params: z.object({ projectId: z.string().min(1) })
    },
    onRequest: auth,
    handler: async (req) => ({
      delegations: await server.services.agentVaultCe.listDelegations(
        req.actor,
        req.params.projectId
      )
    })
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/delegations",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvCreateDelegation${versionTag}`,
      params: z.object({ projectId: z.string().min(1) }),
      body: z.object({
        delegateeName: z.string().trim().min(1).max(128),
        bundleId: z.string().uuid().nullable().optional(),
        maxCalls: z.number().int().min(1).max(100000).nullable().optional(),
        ttlMinutes: z.number().int().min(1).max(10080).optional()
      })
    },
    onRequest: auth,
    handler: async (req) => ({
      delegation: await server.services.agentVaultCe.createDelegation(
        req.actor,
        req.params.projectId,
        req.body
      )
    })
  });

  server.route({
    method: "DELETE",
    url: "/projects/:projectId/delegations/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvRevokeDelegation${versionTag}`,
      params: z.object({ projectId: z.string().min(1), id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.agentVaultCe.revokeDelegation(req.actor, req.params.projectId, req.params.id)
  });

  // OAuth Connections
  server.route({
    method: "GET",
    url: "/projects/:projectId/oauth-connections",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceAvListOAuthConnections${versionTag}`,
      params: z.object({ projectId: z.string().min(1) })
    },
    onRequest: auth,
    handler: async (req) => ({
      oauthConnections: await server.services.agentVaultCe.listOAuthConnections(
        req.actor,
        req.params.projectId
      )
    })
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/oauth-connections",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvCreateOAuthConnection${versionTag}`,
      params: z.object({ projectId: z.string().min(1) }),
      body: z.object({
        name: z.string().trim().min(1).max(128),
        provider: z.string().trim().min(1).max(64),
        clientId: z.string().trim().min(1).max(256),
        clientSecret: z.string().min(1).max(4096),
        authorizeUrl: z.string().url().max(512),
        tokenUrl: z.string().url().max(512),
        scopes: z.string().max(512).optional(),
        credentialId: z.string().uuid().nullable().optional()
      })
    },
    onRequest: auth,
    handler: async (req) => ({
      oauthConnection: await server.services.agentVaultCe.createOAuthConnection(
        req.actor,
        req.params.projectId,
        req.body
      )
    })
  });

  server.route({
    method: "DELETE",
    url: "/projects/:projectId/oauth-connections/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvDeleteOAuthConnection${versionTag}`,
      params: z.object({ projectId: z.string().min(1), id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.agentVaultCe.deleteOAuthConnection(
        req.actor,
        req.params.projectId,
        req.params.id
      )
  });

  server.route({
    method: "GET",
    url: "/projects/:projectId/oauth-connections/:id/authorize",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceAvOAuthAuthorize${versionTag}`,
      params: z.object({ projectId: z.string().min(1), id: z.string().uuid() }),
      querystring: z.object({ redirectUri: z.string().url() })
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.agentVaultCe.buildOAuthAuthorizeUrl(
        req.actor,
        req.params.projectId,
        req.params.id,
        req.query.redirectUri
      )
  });

  server.route({
    method: "GET",
    url: "/oauth/callback",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvOAuthCallback${versionTag}`,
      querystring: z.object({ code: z.string().min(1), state: z.string().min(1) })
    },
    handler: async (req) =>
      server.services.agentVaultCe.handleOAuthCallback(req.query.code, req.query.state)
  });

  // Variables & Proxy CA
  server.route({
    method: "GET",
    url: "/projects/:projectId/variables",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceAvListVariables${versionTag}`,
      params: z.object({ projectId: z.string().min(1) })
    },
    onRequest: auth,
    handler: async (req) => ({
      variables: await server.services.agentVaultCe.listVariables(req.actor, req.params.projectId)
    })
  });

  server.route({
    method: "PUT",
    url: "/projects/:projectId/variables",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvUpsertVariable${versionTag}`,
      params: z.object({ projectId: z.string().min(1) }),
      body: z.object({
        key: z.string().trim().min(1).max(128),
        value: z.string().max(16384),
        description: z.string().max(512).nullable().optional()
      })
    },
    onRequest: auth,
    handler: async (req) => ({
      variable: await server.services.agentVaultCe.upsertVariable(
        req.actor,
        req.params.projectId,
        req.body
      )
    })
  });

  server.route({
    method: "DELETE",
    url: "/projects/:projectId/variables/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvDeleteVariable${versionTag}`,
      params: z.object({ projectId: z.string().min(1), id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.agentVaultCe.deleteVariable(req.actor, req.params.projectId, req.params.id)
  });

  server.route({
    method: "GET",
    url: "/projects/:projectId/proxy-ca",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceAvGetProxyCa${versionTag}`,
      params: z.object({ projectId: z.string().min(1) })
    },
    onRequest: auth,
    handler: async (req) => ({
      proxyCa: await server.services.agentVaultCe.getProxyCa(req.actor, req.params.projectId)
    })
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/proxy-ca",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvGenerateProxyCa${versionTag}`,
      params: z.object({ projectId: z.string().min(1) }),
      body: z.object({ commonName: z.string().max(256).optional() }).optional()
    },
    onRequest: auth,
    handler: async (req) => ({
      proxyCa: await server.services.agentVaultCe.generateProxyCa(
        req.actor,
        req.params.projectId,
        req.body?.commonName
      )
    })
  });

  // Skills & Hooks & Logs
  server.route({
    method: "GET",
    url: "/projects/:projectId/skills",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceAvListSkills${versionTag}`,
      params: z.object({ projectId: z.string().min(1) })
    },
    onRequest: auth,
    handler: async (req) => ({
      skills: await server.services.agentVaultCe.listSkills(req.actor, req.params.projectId)
    })
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/skills",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvCreateSkill${versionTag}`,
      params: z.object({ projectId: z.string().min(1) }),
      body: z.object({
        name: z.string().trim().min(1).max(128),
        credentialId: z.string().uuid().nullable().optional(),
        method: z.string().max(16).optional(),
        pathTemplate: z.string().max(512).optional(),
        inputSchema: z.record(z.unknown()).optional(),
        riskLevel: z.enum(["low", "medium", "high"]).optional(),
        requireApproval: z.boolean().optional()
      })
    },
    onRequest: auth,
    handler: async (req) => ({
      skill: await server.services.agentVaultCe.createSkill(
        req.actor,
        req.params.projectId,
        req.body
      )
    })
  });

  server.route({
    method: "PATCH",
    url: "/projects/:projectId/skills/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvUpdateSkill${versionTag}`,
      params: z.object({ projectId: z.string().min(1), id: z.string().uuid() }),
      body: z.object({
        name: z.string().trim().min(1).max(128).optional(),
        credentialId: z.string().uuid().nullable().optional(),
        method: z.string().max(16).optional(),
        pathTemplate: z.string().max(512).optional(),
        inputSchema: z.record(z.unknown()).optional(),
        riskLevel: z.enum(["low", "medium", "high"]).optional(),
        requireApproval: z.boolean().optional()
      })
    },
    onRequest: auth,
    handler: async (req) => ({
      skill: await server.services.agentVaultCe.updateSkill(
        req.actor,
        req.params.projectId,
        req.params.id,
        req.body
      )
    })
  });

  server.route({
    method: "DELETE",
    url: "/projects/:projectId/skills/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvDeleteSkill${versionTag}`,
      params: z.object({ projectId: z.string().min(1), id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.agentVaultCe.deleteSkill(req.actor, req.params.projectId, req.params.id)
  });

  server.route({
    method: "GET",
    url: "/projects/:projectId/hooks",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceAvListHooks${versionTag}`,
      params: z.object({ projectId: z.string().min(1) })
    },
    onRequest: auth,
    handler: async (req) => ({
      hooks: await server.services.agentVaultCe.listHooks(req.actor, req.params.projectId)
    })
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/hooks",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvCreateHook${versionTag}`,
      params: z.object({ projectId: z.string().min(1) }),
      body: z.object({
        name: z.string().trim().min(1).max(128),
        stage: z.enum(["pre", "post"]),
        hookType: z.enum(["pii_redact", "regex_block", "webhook", "approval"]),
        config: z.record(z.unknown()).optional(),
        isActive: z.boolean().optional(),
        priority: z.number().int().min(1).max(1000).optional()
      })
    },
    onRequest: auth,
    handler: async (req) => ({
      hook: await server.services.agentVaultCe.createHook(
        req.actor,
        req.params.projectId,
        req.body
      )
    })
  });

  server.route({
    method: "PATCH",
    url: "/projects/:projectId/hooks/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvUpdateHook${versionTag}`,
      params: z.object({ projectId: z.string().min(1), id: z.string().uuid() }),
      body: z.object({
        name: z.string().trim().min(1).max(128).optional(),
        stage: z.enum(["pre", "post"]).optional(),
        hookType: z.enum(["pii_redact", "regex_block", "webhook", "approval"]).optional(),
        config: z.record(z.unknown()).optional(),
        isActive: z.boolean().optional(),
        priority: z.number().int().min(1).max(1000).optional()
      })
    },
    onRequest: auth,
    handler: async (req) => ({
      hook: await server.services.agentVaultCe.updateHook(
        req.actor,
        req.params.projectId,
        req.params.id,
        req.body
      )
    })
  });

  server.route({
    method: "DELETE",
    url: "/projects/:projectId/hooks/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvDeleteHook${versionTag}`,
      params: z.object({ projectId: z.string().min(1), id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.agentVaultCe.deleteHook(req.actor, req.params.projectId, req.params.id)
  });

  server.route({
    method: "GET",
    url: "/projects/:projectId/session-logs",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceAvListSessionLogs${versionTag}`,
      params: z.object({ projectId: z.string().min(1) }),
      querystring: z.object({
        format: z.enum(["json", "csv"]).optional(),
        limit: z.coerce.number().int().min(1).max(500).optional(),
        cursor: z.string().min(1).max(512).optional()
      })
    },
    onRequest: auth,
    handler: async (req, reply) => {
      if (req.query.format === "csv") {
        const exported = await server.services.agentVaultCe.exportSessionLogs(
          req.actor,
          req.params.projectId,
          "csv"
        );
        return reply
          .header("Content-Type", exported.contentType)
          .header("Content-Disposition", 'attachment; filename="agent-vault-logs.csv"')
          .send(exported.body);
      }
      return server.services.agentVaultCe.listSessionLogs(req.actor, req.params.projectId, {
        limit: req.query.limit,
        cursor: req.query.cursor
      });
    }
  });

  // Quotas & Usage
  server.route({
    method: "GET",
    url: "/projects/:projectId/quotas",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceAvListQuotas${versionTag}`,
      params: z.object({ projectId: z.string().min(1) })
    },
    onRequest: auth,
    handler: async (req) => ({
      quotas: await server.services.agentVaultCe.listQuotas(req.actor, req.params.projectId)
    })
  });

  server.route({
    method: "PUT",
    url: "/projects/:projectId/quotas",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvUpsertQuota${versionTag}`,
      params: z.object({ projectId: z.string().min(1) }),
      body: z.object({
        scopeType: z.enum(["project", "session", "bundle"]).optional(),
        scopeId: z.string().max(128).optional(),
        rpmLimit: z.number().int().min(1).max(100000).nullable().optional(),
        dailyRequestLimit: z.number().int().min(1).max(10000000).nullable().optional(),
        monthlyTokenLimit: z.number().int().min(1).nullable().optional(),
        monthlyCostCentsLimit: z.number().int().min(1).nullable().optional()
      })
    },
    onRequest: auth,
    handler: async (req) => ({
      quota: await server.services.agentVaultCe.upsertQuota(
        req.actor,
        req.params.projectId,
        req.body
      )
    })
  });

  server.route({
    method: "DELETE",
    url: "/projects/:projectId/quotas/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvDeleteQuota${versionTag}`,
      params: z.object({ projectId: z.string().min(1), id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.agentVaultCe.deleteQuota(req.actor, req.params.projectId, req.params.id)
  });

  server.route({
    method: "GET",
    url: "/projects/:projectId/usage/summary",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceAvUsageSummary${versionTag}`,
      params: z.object({ projectId: z.string().min(1) }),
      querystring: z.object({ days: z.coerce.number().int().min(1).max(365).optional() })
    },
    onRequest: auth,
    handler: async (req) => ({
      summary: await server.services.agentVaultCe.getUsageSummary(
        req.actor,
        req.params.projectId,
        req.query.days ?? 30
      )
    })
  });

  // Brokered Proxy Execution (authenticated via av_sess_... Bearer token)
  server.route({
    method: "POST",
    url: "/proxy/execute",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvProxyExecute${versionTag}`,
      body: z.object({
        credentialSlug: z.string().trim().min(1).max(128),
        method: z.string().trim().min(1).max(16).default("GET"),
        targetUrl: z.string().max(1024).optional(),
        path: z.string().max(512).optional(),
        headers: z.record(z.string()).optional(),
        body: z.string().max(1048576).optional()
      })
    },
    handler: async (req) => {
      const sessionToken = extractBearerSessionToken(req.headers.authorization);
      return server.services.agentVaultCe.executeBrokeredRequest({
        sessionToken,
        credentialSlug: req.body.credentialSlug,
        method: req.body.method,
        targetUrl: req.body.targetUrl,
        path: req.body.path,
        headers: req.body.headers,
        body: req.body.body,
        clientIp: req.realIp,
        approvalId: getApprovalId(req.headers["x-agent-vault-approval-id"])
      });
    }
  });

  server.route({
    method: "GET",
    url: "/approvals/:requestId",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceAvApprovalStatus${versionTag}`,
      params: z.object({ requestId: z.string().uuid() })
    },
    handler: async (req) =>
      server.services.agentVaultCe.getApprovalStatus(
        extractBearerSessionToken(req.headers.authorization),
        req.params.requestId
      )
  });

  server.route({
    method: "POST",
    url: "/proxy/skills/:skillName/execute",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvProxyExecuteSkill${versionTag}`,
      params: z.object({ skillName: z.string().trim().min(1).max(128) }),
      body: z
        .object({
          args: z.record(z.string()).optional(),
          bodyTemplate: z.string().max(1048576).optional(),
          body: z.string().max(1048576).optional(),
          headers: z.record(z.string()).optional()
        })
        .optional()
    },
    handler: async (req) => {
      const sessionToken = extractBearerSessionToken(req.headers.authorization);
      return server.services.agentVaultCe.executeSkillByName({
        sessionToken,
        skillName: req.params.skillName,
        args: req.body?.args,
        bodyTemplate: req.body?.bodyTemplate ?? req.body?.body,
        headers: req.body?.headers
      });
    }
  });

  server.route({
    method: ["GET", "POST", "PUT", "PATCH", "DELETE"],
    url: "/proxy/:credentialSlug/*",
    config: { rateLimit: writeLimit },
    schema: {
      hide: true,
      operationId: `ceAvProxyTransparent${versionTag}`,
      params: z.object({ credentialSlug: z.string().min(1), "*": z.string() })
    },
    handler: async (req, reply) => {
      const sessionToken = extractBearerSessionToken(req.headers.authorization);
      let rawBody: string | undefined;
      if (typeof req.body === "string") {
        rawBody = req.body;
      } else if (req.body !== undefined && req.body !== null) {
        rawBody = JSON.stringify(req.body);
      }
      const result = await server.services.agentVaultCe.executeBrokeredRequest({
        sessionToken,
        credentialSlug: req.params.credentialSlug,
        method: req.method,
        path: `/${req.params["*"]}`,
        headers: {
          ...(typeof req.headers["content-type"] === "string"
            ? { "Content-Type": req.headers["content-type"] }
            : {})
        },
        body: rawBody,
        clientIp: req.realIp,
        approvalId: getApprovalId(req.headers["x-agent-vault-approval-id"])
      });
      return reply
        .code(result.status)
        .header("Content-Type", result.contentType)
        .send(result.body);
    }
  });

  server.route({
    method: "GET",
    url: "/projects/:projectId/session-log-storage",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceAvGetSessionLogStorage${versionTag}`,
      params: z.object({ projectId: z.string().min(1) })
    },
    onRequest: auth,
    handler: async (req) => ({
      storage: await server.services.agentVaultCe.getSessionLogStorage(
        req.actor,
        req.params.projectId
      )
    })
  });

  server.route({
    method: "PUT",
    url: "/projects/:projectId/session-log-storage",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvUpsertSessionLogStorage${versionTag}`,
      params: z.object({ projectId: z.string().min(1) }),
      body: z.object({
        storageBackend: z.enum(["db", "s3"]),
        s3Bucket: z.string().max(255).nullable().optional(),
        s3Region: z.string().max(64).nullable().optional(),
        s3Endpoint: z.string().max(512).nullable().optional(),
        s3Prefix: z.string().max(255).optional(),
        s3ForcePathStyle: z.boolean().optional(),
        s3AccessKeyId: z.string().max(255).optional(),
        s3SecretAccessKey: z.string().max(512).optional(),
        alertWebhookUrl: z.string().max(512).nullable().optional()
      })
    },
    onRequest: auth,
    handler: async (req) => ({
      storage: await server.services.agentVaultCe.upsertSessionLogStorage(
        req.actor,
        req.params.projectId,
        req.body
      )
    })
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/session-log-storage/test",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAvTestSessionLogStorage${versionTag}`,
      params: z.object({ projectId: z.string().min(1) }),
      body: z.object({
        s3Endpoint: z.string().max(512).nullable().optional(),
        s3Bucket: z.string().max(255).nullable().optional(),
        s3Region: z.string().max(64).nullable().optional()
      })
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.agentVaultCe.testSessionLogStorage(req.actor, req.body)
  });
};

export const registerAgentVaultCeV1Router = async (server: FastifyZodProvider) => {
  await registerAgentVaultRoutes(server, {
    authModes: [AuthMode.JWT, AuthMode.IDENTITY_ACCESS_TOKEN, AuthMode.OAUTH],
    versionTag: "V1",
    hide: true
  });
};

export const registerAgentVaultCeV4Router = async (server: FastifyZodProvider) => {
  await registerAgentVaultRoutes(server, {
    authModes: [AuthMode.JWT, AuthMode.IDENTITY_ACCESS_TOKEN, AuthMode.OAUTH],
    versionTag: "V4",
    hide: false
  });
};
