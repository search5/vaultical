import { z } from "zod";

import { EventType } from "@app/ee/services/audit-log/audit-log-types";
import { AuthMethod, AuthMode } from "@app/lib/auth/actor-types";
import { getConfig } from "@app/lib/config/env";
import { BadRequestError } from "@app/lib/errors";
import { authRateLimit, readLimit, writeLimit } from "@app/server/config/rateLimiter";
import { verifyAuth } from "@app/server/plugins/auth/verify-auth";

const OAuth2ConfigResponseSchema = z.object({
  id: z.string().uuid(),
  orgId: z.string().uuid(),
  protocolMode: z.enum(["oidc", "oauth2"]),
  configurationType: z.enum(["discovery", "custom"]),
  isActive: z.boolean(),
  displayName: z.string(),
  discoveryUrl: z.string().nullable(),
  issuer: z.string().nullable(),
  authorizationEndpoint: z.string().nullable(),
  tokenEndpoint: z.string().nullable(),
  userinfoEndpoint: z.string().nullable(),
  jwksUri: z.string().nullable(),
  clientId: z.string(),
  hasClientSecret: z.boolean(),
  scopes: z.string(),
  emailClaim: z.string(),
  nameClaim: z.string(),
  groupsClaim: z.string(),
  allowedEmailDomains: z.string().nullable(),
  manageGroupMemberships: z.boolean(),
  usePkce: z.boolean(),
  enforceSso: z.boolean().optional(),
  autoProvisionUsers: z.boolean().optional(),
  pruneRemovedGroupMemberships: z.boolean().optional(),
  createdAt: z.date(),
  updatedAt: z.date()
});

const UpsertOAuth2ConfigBodySchema = z.object({
  protocolMode: z.enum(["oidc", "oauth2"]).default("oidc"),
  configurationType: z.enum(["discovery", "custom"]).default("discovery"),
  isActive: z.boolean().default(false),
  displayName: z.string().trim().min(1).max(64).default("SSO"),
  discoveryUrl: z.string().trim().max(512).nullable().optional(),
  issuer: z.string().trim().max(512).nullable().optional(),
  authorizationEndpoint: z.string().trim().max(512).nullable().optional(),
  tokenEndpoint: z.string().trim().max(512).nullable().optional(),
  userinfoEndpoint: z.string().trim().max(512).nullable().optional(),
  jwksUri: z.string().trim().max(512).nullable().optional(),
  clientId: z.string().trim().min(1).max(256),
  clientSecret: z.string().max(1024).nullable().optional(),
  scopes: z.string().trim().max(512).default("openid email profile"),
  emailClaim: z.string().trim().min(1).max(64).default("email"),
  nameClaim: z.string().trim().min(1).max(64).default("name"),
  groupsClaim: z.string().trim().min(1).max(64).default("groups"),
  allowedEmailDomains: z.string().trim().max(1024).nullable().optional(),
  manageGroupMemberships: z.boolean().default(false),
  usePkce: z.boolean().default(true),
  enforceSso: z.boolean().optional().default(false),
  autoProvisionUsers: z.boolean().optional().default(true),
  pruneRemovedGroupMemberships: z.boolean().optional().default(true)
});

const resolveRequestOrigin = (req: { headers: Record<string, string | string[] | undefined>; protocol: string }) => {
  const cfg = getConfig();
  const forwardedProto = req.headers["x-forwarded-proto"];
  const forwardedHost = req.headers["x-forwarded-host"] ?? req.headers.host;
  const proto = Array.isArray(forwardedProto) ? forwardedProto[0] : forwardedProto;
  const host = Array.isArray(forwardedHost) ? forwardedHost[0] : forwardedHost;
  if (host) {
    return `${proto || req.protocol || "http"}://${host}`;
  }
  return cfg.SITE_URL || "http://localhost:8080";
};

const registerManagementRoutes = async (
  server: FastifyZodProvider,
  { authModes, versionTag, hide }: { authModes: AuthMode[]; versionTag: "V1" | "V4"; hide: boolean }
) => {
  const auth = verifyAuth(authModes);

  server.route({
    method: "GET",
    url: "/config",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceGetOAuth2SsoConfig${versionTag}`,
      response: { 200: z.object({ config: OAuth2ConfigResponseSchema.nullable() }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const config = await server.services.oauth2SsoCe.getConfig({ actor: req.actor });
      return { config };
    }
  });

  server.route({
    method: "PUT",
    url: "/config",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceUpsertOAuth2SsoConfig${versionTag}`,
      body: UpsertOAuth2ConfigBodySchema,
      response: { 200: z.object({ config: OAuth2ConfigResponseSchema }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const config = await server.services.oauth2SsoCe.upsertConfig({
        actor: req.actor,
        ...req.body
      });
      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: req.actor.orgId,
        event: {
          type: EventType.UPDATE_ORG,
          metadata: {
            name: `ce-oauth2-sso:upsert:${config.protocolMode}:${config.isActive ? "active" : "inactive"}`
          }
        }
      });
      return { config };
    }
  });

  server.route({
    method: "DELETE",
    url: "/config",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceDeleteOAuth2SsoConfig${versionTag}`,
      response: { 200: z.object({ deleted: z.boolean() }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const result = await server.services.oauth2SsoCe.deleteConfig({ actor: req.actor });
      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: req.actor.orgId,
        event: {
          type: EventType.UPDATE_ORG,
          metadata: {
            name: "ce-oauth2-sso:delete"
          }
        }
      });
      return result;
    }
  });

  server.route({
    method: "POST",
    url: "/config/test-discovery",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceTestOAuth2Discovery${versionTag}`,
      body: z.object({ discoveryUrl: z.string().trim().min(1).max(512) }),
      response: {
        200: z.object({
          issuer: z.string(),
          authorizationEndpoint: z.string(),
          tokenEndpoint: z.string(),
          userinfoEndpoint: z.string().nullable(),
          jwksUri: z.string()
        })
      }
    },
    onRequest: auth,
    handler: async (req) => {
      return server.services.oauth2SsoCe.testDiscovery({
        actor: req.actor,
        discoveryUrl: req.body.discoveryUrl
      });
    }
  });
};

export const registerOAuth2SsoCeV1Router = async (server: FastifyZodProvider) => {
  await registerManagementRoutes(server, {
    authModes: [AuthMode.JWT, AuthMode.OAUTH],
    versionTag: "V1",
    hide: true
  });

  server.route({
    method: "GET",
    url: "/providers/:orgSlug",
    config: { rateLimit: readLimit },
    schema: {
      hide: true,
      operationId: "ceGetOAuth2PublicProviderV1",
      params: z.object({ orgSlug: z.string().trim().min(1).max(128) }),
      response: {
        200: z.object({
          enabled: z.boolean(),
          displayName: z.string().nullable(),
          protocolMode: z.enum(["oidc", "oauth2"]).nullable()
        })
      }
    },
    handler: async (req) => {
      return server.services.oauth2SsoCe.getPublicProvider({ orgSlug: req.params.orgSlug });
    }
  });

  server.route({
    method: "GET",
    url: "/resolve",
    config: { rateLimit: readLimit },
    schema: {
      hide: true,
      operationId: "ceResolveOAuth2PublicProviderV1",
      querystring: z.object({
        orgSlug: z.string().trim().min(1).max(128).optional(),
        domain: z.string().trim().min(1).max(255).optional()
      }),
      response: {
        200: z.object({
          enabled: z.boolean(),
          orgSlug: z.string().nullable(),
          displayName: z.string().nullable(),
          protocolMode: z.enum(["oidc", "oauth2"]).nullable()
        })
      }
    },
    handler: async (req) => {
      return server.services.oauth2SsoCe.resolvePublicProvider({
        orgSlug: req.query.orgSlug,
        domain: req.query.domain
      });
    }
  });

  server.route({
    method: "GET",
    url: "/login/:orgSlug",
    config: { rateLimit: authRateLimit },
    schema: {
      hide: true,
      operationId: "ceInitiateOAuth2LoginV1",
      params: z.object({ orgSlug: z.string().trim().min(1).max(128) })
    },
    handler: async (req, res) => {
      const origin = resolveRequestOrigin(req);
      const callbackUrl = new URL("/api/v1/ce/sso/oauth2/callback", origin).toString();
      const { authorizationUrl } = await server.services.oauth2SsoCe.initiateLogin({
        orgSlug: req.params.orgSlug,
        callbackUrl
      });
      return res.redirect(authorizationUrl);
    }
  });

  server.route({
    method: "GET",
    url: "/callback",
    config: { rateLimit: authRateLimit },
    schema: {
      hide: true,
      operationId: "ceHandleOAuth2CallbackV1",
      querystring: z.object({
        code: z.string().trim().min(1).optional(),
        state: z.string().trim().min(1).optional(),
        error: z.string().optional(),
        error_description: z.string().optional()
      })
    },
    handler: async (req, res) => {
      const origin = resolveRequestOrigin(req);
      const isBrowserRequest = Boolean(req.headers.accept?.includes("text/html"));

      try {
        if (req.query.error) {
          throw new BadRequestError({
            message:
              req.query.error_description || `Identity provider returned error: ${req.query.error}`
          });
        }
        if (!req.query.code || !req.query.state) {
          throw new BadRequestError({ message: "Missing authorization code or state parameter." });
        }

        const appCfg = getConfig();
        const result = await server.services.oauth2SsoCe.handleCallback({
          code: req.query.code,
          state: req.query.state,
          ip: req.realIp,
          userAgent: req.headers["user-agent"] ?? ""
        });

        await server.services.auditLog.createAuditLog({
          ...req.auditLogInfo,
          orgId: result.orgId,
          event: {
            type: EventType.USER_LOGIN,
            metadata: {
              organizationId: result.orgId,
              authProvider: AuthMethod.OIDC
            }
          }
        });

        void res.setCookie("jid", result.tokens.refresh, {
          httpOnly: true,
          path: "/api",
          sameSite: "lax",
          secure: appCfg.HTTPS_ENABLED
        });

        const redirectUrl = new URL("/login/select-organization", origin);
        return res.redirect(redirectUrl.toString());
      } catch (err) {
        if (isBrowserRequest) {
          const message =
            err instanceof Error && err.message ? err.message : "OAuth 2.0 / OIDC SSO login failed.";
          const errorUrl = new URL("/login", origin);
          errorUrl.searchParams.set("ceSsoError", message);
          return res.redirect(errorUrl.toString());
        }
        throw err;
      }
    }
  });
};

export const registerOAuth2SsoCeV4Router = async (server: FastifyZodProvider) => {
  await registerManagementRoutes(server, {
    authModes: [AuthMode.JWT, AuthMode.IDENTITY_ACCESS_TOKEN, AuthMode.OAUTH],
    versionTag: "V4",
    hide: false
  });
};
