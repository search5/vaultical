import { z } from "zod";

import { EventType } from "@app/domains/platform/audit-log/ce/module";
import { AuthMethod, AuthMode } from "@app/lib/auth/actor-types";
import { getConfig } from "@app/lib/config/env";
import { authRateLimit, readLimit, writeLimit } from "@app/server/config/rateLimiter";
import { verifyAuth } from "@app/server/plugins/auth/verify-auth";

const LdapConfigResponseSchema = z.object({
  id: z.string().uuid(),
  orgId: z.string().uuid(),
  isActive: z.boolean(),
  url: z.string(),
  bindDN: z.string(),
  hasBindPass: z.boolean(),
  searchBase: z.string(),
  searchFilter: z.string(),
  uniqueUserAttribute: z.string(),
  emailAttribute: z.string(),
  firstNameAttribute: z.string(),
  lastNameAttribute: z.string(),
  groupSearchBase: z.string().nullable(),
  groupSearchFilter: z.string(),
  groupNameAttribute: z.string(),
  caCert: z.string().nullable(),
  tlsRejectUnauthorized: z.boolean(),
  allowedEmailDomains: z.array(z.string()),
  autoProvisionUsers: z.boolean(),
  manageGroupMemberships: z.boolean(),
  useStartTls: z.boolean().optional(),
  enforceSso: z.boolean().optional(),
  resolveNestedGroups: z.boolean().optional(),
  pruneRemovedGroupMemberships: z.boolean().optional(),
  periodicSyncEnabled: z.boolean().optional(),
  syncIntervalMinutes: z.number().optional(),
  createdAt: z.date(),
  updatedAt: z.date()
});

const UpsertLdapConfigBodySchema = z.object({
  isActive: z.boolean().default(false),
  url: z.string().trim().min(1).max(1024),
  bindDN: z.string().trim().min(1).max(1024),
  bindPass: z.string().max(1024).optional(),
  searchBase: z.string().trim().min(1).max(1024),
  searchFilter: z.string().trim().min(1).max(512).default("(uid={{username}})"),
  uniqueUserAttribute: z.string().trim().min(1).max(128).default("uid"),
  emailAttribute: z.string().trim().min(1).max(128).default("mail"),
  firstNameAttribute: z.string().trim().min(1).max(128).default("givenName"),
  lastNameAttribute: z.string().trim().min(1).max(128).default("sn"),
  groupSearchBase: z.string().trim().max(1024).nullable().optional(),
  groupSearchFilter: z
    .string()
    .trim()
    .min(1)
    .max(512)
    .default("(|(member={{dn}})(memberUid={{username}}))"),
  groupNameAttribute: z.string().trim().min(1).max(128).default("cn"),
  caCert: z.string().max(16384).nullable().optional(),
  tlsRejectUnauthorized: z.boolean().default(true),
  allowedEmailDomains: z.array(z.string().trim().max(255)).max(100).default([]),
  autoProvisionUsers: z.boolean().default(true),
  manageGroupMemberships: z.boolean().default(false),
  useStartTls: z.boolean().optional().default(false),
  enforceSso: z.boolean().optional().default(false),
  resolveNestedGroups: z.boolean().optional().default(false),
  pruneRemovedGroupMemberships: z.boolean().optional().default(true),
  periodicSyncEnabled: z.boolean().optional().default(false),
  syncIntervalMinutes: z.number().int().min(5).max(1440).optional().default(60)
});

const TestLdapConnectionBodySchema = z.object({
  url: z.string().trim().min(1).max(1024),
  bindDN: z.string().trim().min(1).max(1024),
  bindPass: z.string().max(1024).optional(),
  searchBase: z.string().trim().min(1).max(1024),
  caCert: z.string().max(16384).nullable().optional(),
  tlsRejectUnauthorized: z.boolean().default(true)
});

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
      operationId: `ceGetLdapSsoConfig${versionTag}`,
      response: { 200: z.object({ config: LdapConfigResponseSchema.nullable() }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const config = await server.services.ldapSsoCe.getConfig(req.actor);
      return { config };
    }
  });

  server.route({
    method: "PUT",
    url: "/config",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceUpsertLdapSsoConfig${versionTag}`,
      body: UpsertLdapConfigBodySchema,
      response: { 200: z.object({ config: LdapConfigResponseSchema }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const config = await server.services.ldapSsoCe.upsertConfig(req.actor, req.body);
      await server.services.auditLogRecorderService.record(req.actor, {
        event: {
          type: EventType.CE_SSO_CONFIG_UPSERT,
          metadata: { protocol: "ldap", isActive: config.isActive }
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
      operationId: `ceDeleteLdapSsoConfig${versionTag}`,
      response: { 200: z.object({ deleted: z.boolean() }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const result = await server.services.ldapSsoCe.deleteConfig(req.actor);
      await server.services.auditLogRecorderService.record(req.actor, {
        event: { type: EventType.CE_SSO_CONFIG_DELETE, metadata: { protocol: "ldap" } }
      });
      return result;
    }
  });

  server.route({
    method: "POST",
    url: "/config/test-connection",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceTestLdapSsoConnection${versionTag}`,
      body: TestLdapConnectionBodySchema,
      response: {
        200: z.object({
          ok: z.literal(true),
          latencyMs: z.number(),
          sampleEntryCount: z.number()
        })
      }
    },
    onRequest: auth,
    handler: async (req) => server.services.ldapSsoCe.testConnection(req.actor, req.body)
  });

  server.route({
    method: "POST",
    url: "/config/sync-now",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceLdapSsoSyncNow${versionTag}`,
      response: { 200: z.object({ requested: z.literal(true) }) }
    },
    onRequest: auth,
    handler: async (req) => server.services.ldapSsoCe.requestSyncNow(req.actor)
  });
};

export const registerLdapSsoCeV1Router = async (server: FastifyZodProvider) => {
  await registerManagementRoutes(server, {
    authModes: [AuthMode.JWT, AuthMode.IDENTITY_ACCESS_TOKEN],
    versionTag: "V1",
    hide: true
  });

  server.route({
    method: "GET",
    url: "/resolve",
    config: { rateLimit: authRateLimit },
    schema: {
      hide: true,
      operationId: "ceResolveLdapSsoV1",
      querystring: z.object({
        orgSlug: z.string().trim().min(1).max(128)
      }),
      response: {
        200: z.object({
          enabled: z.boolean(),
          organizationSlug: z.string()
        })
      }
    },
    handler: async (req) => server.services.ldapSsoCe.resolveActiveConfig(req.query.orgSlug)
  });

  server.route({
    method: "POST",
    url: "/login",
    config: { rateLimit: authRateLimit },
    schema: {
      hide: true,
      operationId: "ceLoginLdapSsoV1",
      body: z.object({
        organizationSlug: z.string().trim().min(1).max(128),
        username: z.string().trim().min(1).max(256),
        password: z.string().min(1).max(512)
      }),
      response: {
        200: z.object({
          nextUrl: z.string(),
          token: z.string(),
          organizationId: z.string().uuid(),
          user: z.object({
            id: z.string().uuid(),
            email: z.string().nullable(),
            firstName: z.string().nullable(),
            lastName: z.string().nullable()
          })
        })
      }
    },
    handler: async (req, res) => {
      const appCfg = getConfig();
      const result = await server.services.ldapSsoCe.authenticateWithLdap({
        organizationSlug: req.body.organizationSlug,
        username: req.body.username,
        password: req.body.password,
        ip: req.realIp,
        userAgent: req.headers["user-agent"] ?? ""
      });

      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: result.organizationId,
        event: {
          type: EventType.USER_LOGIN,
          metadata: {
            organizationId: result.organizationId,
            authProvider: AuthMethod.LDAP
          }
        }
      });

      void res.setCookie("jid", result.tokens.refresh, {
        httpOnly: true,
        path: "/api",
        sameSite: "lax",
        secure: appCfg.HTTPS_ENABLED
      });

      return {
        nextUrl: "/login/select-organization",
        token: result.tokens.access,
        organizationId: result.organizationId,
        user: {
          id: result.user.id,
          email: result.user.email ?? null,
          firstName: result.user.firstName ?? null,
          lastName: result.user.lastName ?? null
        }
      };
    }
  });
};

export const registerLdapSsoCeV4Router = async (server: FastifyZodProvider) => {
  await registerManagementRoutes(server, {
    authModes: [AuthMode.JWT, AuthMode.IDENTITY_ACCESS_TOKEN, AuthMode.OAUTH],
    versionTag: "V4",
    hide: false
  });
};
