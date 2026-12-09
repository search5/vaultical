import { z } from "zod";

import { EventType } from "@app/ee/services/audit-log/audit-log-types";
import { AuthMethod, AuthMode } from "@app/lib/auth/actor-types";
import { getConfig } from "@app/lib/config/env";
import { BadRequestError } from "@app/lib/errors";
import { parseSamlIdpMetadataXml } from "@app/services/sso-ce/sso-ce-policy-fns";
import { authRateLimit, readLimit, writeLimit } from "@app/server/config/rateLimiter";
import { verifyAuth } from "@app/server/plugins/auth/verify-auth";

const SamlConfigResponseSchema = z.object({
  id: z.string().uuid(),
  orgId: z.string().uuid(),
  isActive: z.boolean(),
  displayName: z.string(),
  entryPoint: z.string(),
  issuer: z.string(),
  idpIssuer: z.string().nullable(),
  hasIdpCert: z.boolean(),
  certFingerprint: z.string().nullable(),
  certNotAfter: z.date().nullable(),
  emailAttribute: z.string(),
  firstNameAttribute: z.string(),
  lastNameAttribute: z.string(),
  groupsAttribute: z.string(),
  allowedEmailDomains: z.string().nullable(),
  manageGroupMemberships: z.boolean(),
  allowIdpInitiated: z.boolean(),
  wantAssertionsSigned: z.boolean(),
  enforceSso: z.boolean().optional(),
  autoProvisionUsers: z.boolean().optional(),
  pruneRemovedGroupMemberships: z.boolean().optional(),
  createdAt: z.date(),
  updatedAt: z.date()
});

const UpsertSamlConfigBodySchema = z.object({
  isActive: z.boolean().default(false),
  displayName: z.string().trim().min(1).max(64).default("SAML SSO"),
  entryPoint: z.string().trim().min(1).max(512),
  issuer: z.string().trim().min(1).max(512),
  idpIssuer: z.string().trim().max(512).nullable().optional(),
  idpCert: z.string().max(16384).nullable().optional(),
  emailAttribute: z.string().trim().min(1).max(128).default("email"),
  firstNameAttribute: z.string().trim().min(1).max(128).default("firstName"),
  lastNameAttribute: z.string().trim().min(1).max(128).default("lastName"),
  groupsAttribute: z.string().trim().min(1).max(128).default("groups"),
  allowedEmailDomains: z.string().trim().max(1024).nullable().optional(),
  manageGroupMemberships: z.boolean().default(false),
  allowIdpInitiated: z.boolean().default(false),
  wantAssertionsSigned: z.boolean().default(true),
  enforceSso: z.boolean().optional().default(false),
  autoProvisionUsers: z.boolean().optional().default(true),
  pruneRemovedGroupMemberships: z.boolean().optional().default(true)
});

const resolveRequestOrigin = (req: {
  headers: Record<string, string | string[] | undefined>;
  protocol: string;
}) => {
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
      operationId: `ceGetSamlSsoConfig${versionTag}`,
      response: { 200: z.object({ config: SamlConfigResponseSchema.nullable() }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const config = await server.services.samlSsoCe.getConfig({ actor: req.actor });
      return { config };
    }
  });

  server.route({
    method: "PUT",
    url: "/config",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceUpsertSamlSsoConfig${versionTag}`,
      body: UpsertSamlConfigBodySchema,
      response: { 200: z.object({ config: SamlConfigResponseSchema }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const config = await server.services.samlSsoCe.upsertConfig({
        actor: req.actor,
        ...req.body
      });
      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: req.actor.orgId,
        event: {
          type: EventType.UPDATE_ORG,
          metadata: {
            name: `ce-saml-sso:upsert:${config.isActive ? "active" : "inactive"}`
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
      operationId: `ceDeleteSamlSsoConfig${versionTag}`,
      response: { 200: z.object({ deleted: z.boolean() }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const result = await server.services.samlSsoCe.deleteConfig({ actor: req.actor });
      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: req.actor.orgId,
        event: {
          type: EventType.UPDATE_ORG,
          metadata: {
            name: "ce-saml-sso:delete"
          }
        }
      });
      return result;
    }
  });

  server.route({
    method: "POST",
    url: "/config/parse-idp-metadata",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceParseSamlIdpMetadata${versionTag}`,
      body: z.object({ xml: z.string().min(10).max(524288) }),
      response: {
        200: z.object({
          entryPoint: z.string(),
          idpIssuer: z.string(),
          idpCert: z.string()
        })
      }
    },
    onRequest: auth,
    handler: async (req) => parseSamlIdpMetadataXml(req.body.xml)
  });
};

export const registerSamlSsoCeV1Router = async (server: FastifyZodProvider) => {
  await registerManagementRoutes(server, {
    authModes: [AuthMode.JWT, AuthMode.OAUTH],
    versionTag: "V1",
    hide: true
  });

  server.route({
    method: "GET",
    url: "/resolve",
    config: { rateLimit: readLimit },
    schema: {
      hide: true,
      operationId: "ceResolveSamlPublicProviderV1",
      querystring: z.object({
        orgSlug: z.string().trim().min(1).max(128).optional(),
        domain: z.string().trim().min(1).max(255).optional()
      }),
      response: {
        200: z.object({
          enabled: z.boolean(),
          orgSlug: z.string().nullable(),
          displayName: z.string().nullable()
        })
      }
    },
    handler: async (req) => {
      return server.services.samlSsoCe.resolvePublicProvider({
        orgSlug: req.query.orgSlug,
        domain: req.query.domain
      });
    }
  });

  server.route({
    method: "GET",
    url: "/metadata/:orgSlug",
    config: { rateLimit: readLimit },
    schema: {
      hide: true,
      operationId: "ceGetSamlSpMetadataV1",
      params: z.object({ orgSlug: z.string().trim().min(1).max(128) })
    },
    handler: async (req, res) => {
      const origin = resolveRequestOrigin(req);
      const acsUrl = new URL(
        `/api/v1/ce/sso/saml/acs/${encodeURIComponent(req.params.orgSlug)}`,
        origin
      ).toString();
      const xml = await server.services.samlSsoCe.getSpMetadata({
        orgSlug: req.params.orgSlug,
        acsUrl
      });
      return res.header("Content-Type", "application/xml; charset=utf-8").send(xml);
    }
  });

  server.route({
    method: "GET",
    url: "/login/:orgSlug",
    config: { rateLimit: authRateLimit },
    schema: {
      hide: true,
      operationId: "ceInitiateSamlLoginV1",
      params: z.object({ orgSlug: z.string().trim().min(1).max(128) })
    },
    handler: async (req, res) => {
      const origin = resolveRequestOrigin(req);
      const acsUrl = new URL(
        `/api/v1/ce/sso/saml/acs/${encodeURIComponent(req.params.orgSlug)}`,
        origin
      ).toString();
      const { authorizeUrl } = await server.services.samlSsoCe.initiateLogin({
        orgSlug: req.params.orgSlug,
        acsUrl
      });
      return res.redirect(authorizeUrl);
    }
  });

  server.route({
    method: "POST",
    url: "/acs/:orgSlug",
    config: { rateLimit: authRateLimit },
    schema: {
      hide: true,
      operationId: "ceHandleSamlAcsV1",
      params: z.object({ orgSlug: z.string().trim().min(1).max(128) }),
      body: z.object({
        SAMLResponse: z.string().min(1),
        RelayState: z.string().optional()
      })
    },
    handler: async (req, res) => {
      const origin = resolveRequestOrigin(req);
      const isBrowserRequest = Boolean(req.headers.accept?.includes("text/html"));

      try {
        if (!req.body?.SAMLResponse) {
          throw new BadRequestError({ message: "Missing SAMLResponse parameter." });
        }
        const appCfg = getConfig();
        const acsUrl = new URL(
          `/api/v1/ce/sso/saml/acs/${encodeURIComponent(req.params.orgSlug)}`,
          origin
        ).toString();

        const result = await server.services.samlSsoCe.handleAcsCallback({
          orgSlug: req.params.orgSlug,
          acsUrl,
          samlResponse: req.body.SAMLResponse,
          relayState: req.body.RelayState,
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
              authProvider: AuthMethod.OKTA_SAML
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
            err instanceof Error && err.message ? err.message : "SAML 2.0 SSO login failed.";
          const errorUrl = new URL("/login", origin);
          errorUrl.searchParams.set("ceSsoError", message);
          return res.redirect(errorUrl.toString());
        }
        throw err;
      }
    }
  });
};

export const registerSamlSsoCeV4Router = async (server: FastifyZodProvider) => {
  await registerManagementRoutes(server, {
    authModes: [AuthMode.JWT, AuthMode.IDENTITY_ACCESS_TOKEN, AuthMode.OAUTH],
    versionTag: "V4",
    hide: false
  });
};
