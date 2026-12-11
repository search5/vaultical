import { z } from "zod";

import { EventType } from "@app/domains/platform/audit-log/ce/module";
import { AuthMode } from "@app/lib/auth/actor-types";
import { getConfig } from "@app/lib/config/env";
import { RateLimitError } from "@app/lib/errors";
import { readLimit, scimLimit, writeLimit } from "@app/server/config/rateLimiter";
import { verifyAuth } from "@app/server/plugins/auth/verify-auth";
import { formatScimError } from "@app/services/scim-ce/scim-ce-fns";
import { SCIM_SCHEMAS, ScimHttpError } from "@app/services/scim-ce/scim-ce-types";

const SCIM_CONTENT_TYPE = "application/scim+json; charset=utf-8";

const sendScim = (
  res: {
    code: (status: number) => {
      header: (key: string, value: string) => { send: (body: string) => unknown };
    };
  },
  statusCode: number,
  payload: unknown
) => res.code(statusCode).header("Content-Type", SCIM_CONTENT_TYPE).send(JSON.stringify(payload));

const ScimTokenPublicSchema = z.object({
  id: z.string().uuid(),
  orgId: z.string().uuid(),
  description: z.string(),
  tokenPrefix: z.string(),
  ttlDays: z.number().int().nullable(),
  expiresAt: z.date().nullable(),
  lastUsedAt: z.date().nullable(),
  createdByUserId: z.string().uuid().nullable(),
  createdAt: z.date(),
  updatedAt: z.date()
});

const ScimEventSchema = z.object({
  id: z.string().uuid(),
  orgId: z.string().uuid(),
  tokenId: z.string().uuid().nullable(),
  method: z.string(),
  path: z.string(),
  resourceType: z.enum(["User", "Group"]),
  resourceId: z.string().nullable(),
  statusCode: z.number().int(),
  summary: z.string(),
  createdAt: z.date()
});

const ScimUserBodySchema = z.object({
  schemas: z.array(z.string()).optional(),
  externalId: z.string().max(512).nullable().optional(),
  userName: z.string().max(320).optional(),
  name: z
    .object({
      givenName: z.string().max(128).nullable().optional(),
      familyName: z.string().max(128).nullable().optional(),
      formatted: z.string().max(256).nullable().optional()
    })
    .optional(),
  displayName: z.string().max(256).nullable().optional(),
  emails: z
    .array(
      z.object({
        value: z.string().max(320),
        type: z.string().max(64).optional(),
        primary: z.boolean().optional()
      })
    )
    .optional(),
  active: z.boolean().optional()
});

const ScimGroupBodySchema = z.object({
  schemas: z.array(z.string()).optional(),
  externalId: z.string().max(512).nullable().optional(),
  displayName: z.string().min(1).max(128),
  members: z
    .array(
      z.object({
        value: z.string().min(1).max(128),
        display: z.string().max(320).optional()
      })
    )
    .optional()
});

const ScimPatchBodySchema = z.object({
  schemas: z.array(z.string()).optional(),
  Operations: z.array(
    z.object({
      op: z.string().min(1),
      path: z.string().optional(),
      value: z.unknown().optional()
    })
  )
});

const resolveScimBaseUrl = (req: {
  headers: Record<string, string | string[] | undefined>;
  protocol: string;
}) => {
  const cfg = getConfig();
  const forwardedProto = req.headers["x-forwarded-proto"];
  const forwardedHost = req.headers["x-forwarded-host"] ?? req.headers.host;
  const proto = Array.isArray(forwardedProto) ? forwardedProto[0] : forwardedProto;
  const host = Array.isArray(forwardedHost) ? forwardedHost[0] : forwardedHost;
  const origin = host ? `${proto || req.protocol || "http"}://${host}` : cfg.SITE_URL || "http://localhost:8080";
  return `${origin.replace(/\/+$/, "")}/api/v1/ce/scim/v2`;
};

const registerManagementRoutes = async (
  server: FastifyZodProvider,
  { authModes, versionTag, hide }: { authModes: AuthMode[]; versionTag: "V1" | "V4"; hide: boolean }
) => {
  const auth = verifyAuth(authModes);

  server.route({
    method: "GET",
    url: "/tokens",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceListScimTokens${versionTag}`,
      response: { 200: z.object({ tokens: z.array(ScimTokenPublicSchema) }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const tokens = await server.services.scimCe.listTokens(req.actor);
      return { tokens };
    }
  });

  server.route({
    method: "POST",
    url: "/tokens",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceCreateScimToken${versionTag}`,
      body: z.object({
        description: z.string().trim().max(255).default(""),
        ttlDays: z.number().int().min(1).max(3650).nullable().optional()
      }),
      response: {
        200: z.object({
          token: ScimTokenPublicSchema,
          scimToken: z.string()
        })
      }
    },
    onRequest: auth,
    handler: async (req) => {
      const result = await server.services.scimCe.createToken(req.actor, req.body);
      await server.services.auditLogRecorderService.record(req.actor, {
        event: {
          type: EventType.CE_SCIM_TOKEN_CREATE,
          metadata: { tokenId: result.token.id, tokenPrefix: result.token.tokenPrefix }
        }
      });
      return result;
    }
  });

  server.route({
    method: "DELETE",
    url: "/tokens/:tokenId",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceDeleteScimToken${versionTag}`,
      params: z.object({ tokenId: z.string().uuid() }),
      response: { 200: z.object({ deleted: z.boolean() }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const result = await server.services.scimCe.deleteToken(req.actor, req.params.tokenId);
      await server.services.auditLogRecorderService.record(req.actor, {
        event: { type: EventType.CE_SCIM_TOKEN_DELETE, metadata: { tokenId: req.params.tokenId } }
      });
      return result;
    }
  });

  server.route({
    method: "GET",
    url: "/prerequisites",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceGetScimPrerequisites${versionTag}`,
      response: {
        200: z.object({
          ready: z.boolean(),
          hasVerifiedEmailDomain: z.boolean(),
          hasActiveSamlOrOidc: z.boolean(),
          missing: z.array(z.string())
        })
      }
    },
    onRequest: auth,
    handler: async (req) => server.services.scimCe.getPrerequisites(req.actor)
  });

  server.route({
    method: "GET",
    url: "/events",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceListScimEvents${versionTag}`,
      querystring: z.object({
        limit: z.coerce.number().int().min(1).max(100).default(50)
      }),
      response: { 200: z.object({ events: z.array(ScimEventSchema) }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const events = await server.services.scimCe.listEvents(req.actor, req.query.limit);
      return { events };
    }
  });
};

const registerScimProtocolV2Routes = async (server: FastifyZodProvider) => {
  if (typeof server.hasContentTypeParser === "function" && !server.hasContentTypeParser("application/scim+json")) {
    server.addContentTypeParser("application/scim+json", { parseAs: "string" }, (_req, body, done) => {
      try {
        const parsed: unknown = body ? JSON.parse(String(body)) : {};
        done(null, parsed);
      } catch (err) {
        done(new ScimHttpError(400, err instanceof Error ? err.message : "Invalid JSON body", "invalidSyntax"));
      }
    });
  }

  if (typeof server.setErrorHandler === "function") {
    server.setErrorHandler((err, _req, res) => {
      if (err instanceof RateLimitError) {
        return sendScim(res, 429, formatScimError(429, err.message));
      }
      if (err instanceof ScimHttpError) {
        return sendScim(res, err.statusCode, formatScimError(err.statusCode, err.message, err.scimType));
      }
      const status =
        typeof (err as { statusCode?: number }).statusCode === "number"
          ? (err as { statusCode: number }).statusCode
          : 500;
      return sendScim(
        res,
        status,
        formatScimError(status, err instanceof Error ? err.message : "SCIM internal error")
      );
    });
  }

  const requireScimAuth = async (req: { headers: Record<string, string | string[] | undefined> }) => {
    const authHeader = Array.isArray(req.headers.authorization)
      ? req.headers.authorization[0]
      : req.headers.authorization;
    return server.services.scimCe.authenticateScimToken(authHeader);
  };

  server.route({
    method: "GET",
    url: "/v2/ServiceProviderConfig",
    config: { rateLimit: scimLimit },
    schema: { hide: true, operationId: "ceScimServiceProviderConfigV2" },
    handler: async (req, res) => {
      await requireScimAuth(req);
      const baseUrl = resolveScimBaseUrl(req);
      return sendScim(res, 200, {
        schemas: [SCIM_SCHEMAS.SERVICE_PROVIDER_CONFIG],
        patch: { supported: true },
        bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
        filter: { supported: true, maxResults: 200 },
        changePassword: { supported: false },
        sort: { supported: false },
        etag: { supported: false },
        authenticationSchemes: [
          {
            type: "oauthbearertoken",
            name: "OAuth Bearer Token",
            description: "Authentication scheme using the SCIM Bearer Token standard",
            primary: true
          }
        ],
        meta: {
          location: `${baseUrl}/ServiceProviderConfig`,
          resourceType: "ServiceProviderConfig"
        }
      });
    }
  });

  server.route({
    method: "GET",
    url: "/v2/ResourceTypes",
    config: { rateLimit: scimLimit },
    schema: { hide: true, operationId: "ceScimResourceTypesV2" },
    handler: async (req, res) => {
      await requireScimAuth(req);
      const baseUrl = resolveScimBaseUrl(req);
      return sendScim(res, 200, {
        schemas: [SCIM_SCHEMAS.LIST_RESPONSE],
        totalResults: 2,
        startIndex: 1,
        itemsPerPage: 2,
        Resources: [
          {
            schemas: [SCIM_SCHEMAS.RESOURCE_TYPE],
            id: "User",
            name: "User",
            endpoint: "/Users",
            schema: SCIM_SCHEMAS.USER,
            meta: { location: `${baseUrl}/ResourceTypes/User`, resourceType: "ResourceType" }
          },
          {
            schemas: [SCIM_SCHEMAS.RESOURCE_TYPE],
            id: "Group",
            name: "Group",
            endpoint: "/Groups",
            schema: SCIM_SCHEMAS.GROUP,
            meta: { location: `${baseUrl}/ResourceTypes/Group`, resourceType: "ResourceType" }
          }
        ]
      });
    }
  });

  server.route({
    method: "GET",
    url: "/v2/Schemas",
    config: { rateLimit: scimLimit },
    schema: { hide: true, operationId: "ceScimSchemasV2" },
    handler: async (req, res) => {
      await requireScimAuth(req);
      const baseUrl = resolveScimBaseUrl(req);
      return sendScim(res, 200, {
        schemas: [SCIM_SCHEMAS.LIST_RESPONSE],
        totalResults: 2,
        startIndex: 1,
        itemsPerPage: 2,
        Resources: [
          {
            id: SCIM_SCHEMAS.USER,
            name: "User",
            description: "User Account",
            meta: { resourceType: "Schema", location: `${baseUrl}/Schemas/${SCIM_SCHEMAS.USER}` }
          },
          {
            id: SCIM_SCHEMAS.GROUP,
            name: "Group",
            description: "Group",
            meta: { resourceType: "Schema", location: `${baseUrl}/Schemas/${SCIM_SCHEMAS.GROUP}` }
          }
        ]
      });
    }
  });

  // Users
  server.route({
    method: "GET",
    url: "/v2/Users",
    config: { rateLimit: scimLimit },
    schema: {
      hide: true,
      operationId: "ceScimListUsersV2",
      querystring: z.object({
        filter: z.string().optional(),
        startIndex: z.coerce.number().int().min(1).default(1),
        count: z.coerce.number().int().min(1).max(200).default(100)
      })
    },
    handler: async (req, res) => {
      const { orgId } = await requireScimAuth(req);
      const payload = await server.services.scimCe.listScimUsers({
        orgId,
        baseUrl: resolveScimBaseUrl(req),
        filter: req.query.filter,
        startIndex: req.query.startIndex,
        count: req.query.count
      });
      return sendScim(res, 200, payload);
    }
  });

  server.route({
    method: "GET",
    url: "/v2/Users/:id",
    config: { rateLimit: scimLimit },
    schema: {
      hide: true,
      operationId: "ceScimGetUserV2",
      params: z.object({ id: z.string().uuid() })
    },
    handler: async (req, res) => {
      const { orgId } = await requireScimAuth(req);
      const payload = await server.services.scimCe.getScimUser({
        orgId,
        userId: req.params.id,
        baseUrl: resolveScimBaseUrl(req)
      });
      return sendScim(res, 200, payload);
    }
  });

  server.route({
    method: "POST",
    url: "/v2/Users",
    config: { rateLimit: scimLimit },
    schema: {
      hide: true,
      operationId: "ceScimCreateUserV2",
      body: ScimUserBodySchema
    },
    handler: async (req, res) => {
      const { orgId, tokenId } = await requireScimAuth(req);
      const payload = await server.services.scimCe.createScimUser({
        orgId,
        tokenId,
        baseUrl: resolveScimBaseUrl(req),
        payload: req.body
      });
      return sendScim(res, 201, payload);
    }
  });

  server.route({
    method: "PUT",
    url: "/v2/Users/:id",
    config: { rateLimit: scimLimit },
    schema: {
      hide: true,
      operationId: "ceScimReplaceUserV2",
      params: z.object({ id: z.string().uuid() }),
      body: ScimUserBodySchema
    },
    handler: async (req, res) => {
      const { orgId, tokenId } = await requireScimAuth(req);
      const payload = await server.services.scimCe.replaceScimUser({
        orgId,
        tokenId,
        userId: req.params.id,
        baseUrl: resolveScimBaseUrl(req),
        payload: req.body
      });
      return sendScim(res, 200, payload);
    }
  });

  server.route({
    method: "PATCH",
    url: "/v2/Users/:id",
    config: { rateLimit: scimLimit },
    schema: {
      hide: true,
      operationId: "ceScimPatchUserV2",
      params: z.object({ id: z.string().uuid() }),
      body: ScimPatchBodySchema
    },
    handler: async (req, res) => {
      const { orgId, tokenId } = await requireScimAuth(req);
      const payload = await server.services.scimCe.patchScimUser({
        orgId,
        tokenId,
        userId: req.params.id,
        baseUrl: resolveScimBaseUrl(req),
        operations: req.body.Operations
      });
      return sendScim(res, 200, payload);
    }
  });

  server.route({
    method: "DELETE",
    url: "/v2/Users/:id",
    config: { rateLimit: scimLimit },
    schema: {
      hide: true,
      operationId: "ceScimDeleteUserV2",
      params: z.object({ id: z.string().uuid() })
    },
    handler: async (req, res) => {
      const { orgId, tokenId } = await requireScimAuth(req);
      await server.services.scimCe.deleteScimUser({
        orgId,
        tokenId,
        userId: req.params.id
      });
      return res.code(204).send();
    }
  });

  // Groups
  server.route({
    method: "GET",
    url: "/v2/Groups",
    config: { rateLimit: scimLimit },
    schema: {
      hide: true,
      operationId: "ceScimListGroupsV2",
      querystring: z.object({
        filter: z.string().optional(),
        startIndex: z.coerce.number().int().min(1).default(1),
        count: z.coerce.number().int().min(1).max(200).default(100)
      })
    },
    handler: async (req, res) => {
      const { orgId } = await requireScimAuth(req);
      const payload = await server.services.scimCe.listScimGroups({
        orgId,
        baseUrl: resolveScimBaseUrl(req),
        filter: req.query.filter,
        startIndex: req.query.startIndex,
        count: req.query.count
      });
      return sendScim(res, 200, payload);
    }
  });

  server.route({
    method: "GET",
    url: "/v2/Groups/:id",
    config: { rateLimit: scimLimit },
    schema: {
      hide: true,
      operationId: "ceScimGetGroupV2",
      params: z.object({ id: z.string().uuid() })
    },
    handler: async (req, res) => {
      const { orgId } = await requireScimAuth(req);
      const payload = await server.services.scimCe.getScimGroup({
        orgId,
        groupId: req.params.id,
        baseUrl: resolveScimBaseUrl(req)
      });
      return sendScim(res, 200, payload);
    }
  });

  server.route({
    method: "POST",
    url: "/v2/Groups",
    config: { rateLimit: scimLimit },
    schema: {
      hide: true,
      operationId: "ceScimCreateGroupV2",
      body: ScimGroupBodySchema
    },
    handler: async (req, res) => {
      const { orgId, tokenId } = await requireScimAuth(req);
      const payload = await server.services.scimCe.createScimGroup({
        orgId,
        tokenId,
        baseUrl: resolveScimBaseUrl(req),
        payload: req.body
      });
      return sendScim(res, 201, payload);
    }
  });

  server.route({
    method: "PUT",
    url: "/v2/Groups/:id",
    config: { rateLimit: scimLimit },
    schema: {
      hide: true,
      operationId: "ceScimReplaceGroupV2",
      params: z.object({ id: z.string().uuid() }),
      body: ScimGroupBodySchema
    },
    handler: async (req, res) => {
      const { orgId, tokenId } = await requireScimAuth(req);
      const payload = await server.services.scimCe.replaceScimGroup({
        orgId,
        tokenId,
        groupId: req.params.id,
        baseUrl: resolveScimBaseUrl(req),
        payload: req.body
      });
      return sendScim(res, 200, payload);
    }
  });

  server.route({
    method: "PATCH",
    url: "/v2/Groups/:id",
    config: { rateLimit: scimLimit },
    schema: {
      hide: true,
      operationId: "ceScimPatchGroupV2",
      params: z.object({ id: z.string().uuid() }),
      body: ScimPatchBodySchema
    },
    handler: async (req, res) => {
      const { orgId, tokenId } = await requireScimAuth(req);
      const payload = await server.services.scimCe.patchScimGroup({
        orgId,
        tokenId,
        groupId: req.params.id,
        baseUrl: resolveScimBaseUrl(req),
        operations: req.body.Operations
      });
      return sendScim(res, 200, payload);
    }
  });

  server.route({
    method: "DELETE",
    url: "/v2/Groups/:id",
    config: { rateLimit: scimLimit },
    schema: {
      hide: true,
      operationId: "ceScimDeleteGroupV2",
      params: z.object({ id: z.string().uuid() })
    },
    handler: async (req, res) => {
      const { orgId, tokenId } = await requireScimAuth(req);
      await server.services.scimCe.deleteScimGroup({
        orgId,
        tokenId,
        groupId: req.params.id
      });
      return res.code(204).send();
    }
  });
};

export const registerScimCeV1Router = async (server: FastifyZodProvider) => {
  await registerManagementRoutes(server, {
    authModes: [AuthMode.JWT, AuthMode.IDENTITY_ACCESS_TOKEN],
    versionTag: "V1",
    hide: true
  });
  await server.register(registerScimProtocolV2Routes);
};

export const registerScimCeV4Router = async (server: FastifyZodProvider) => {
  await registerManagementRoutes(server, {
    authModes: [AuthMode.JWT, AuthMode.IDENTITY_ACCESS_TOKEN, AuthMode.OAUTH],
    versionTag: "V4",
    hide: false
  });
};
