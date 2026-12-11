import type WebSocket from "ws";
import { z } from "zod";

import { EventType } from "@app/domains/platform/audit-log/ce/module";
import { AuthMode } from "@app/lib/auth/actor-types";
import { readLimit, writeLimit } from "@app/server/config/rateLimiter";
import { verifyAuth } from "@app/server/plugins/auth/verify-auth";

const ResourceTypeSchema = z.enum([
  "postgres",
  "mysql",
  "redis",
  "mongodb",
  "mssql",
  "clickhouse",
  "cubrid",
  "kubernetes",
  "ssh",
  "web",
  "rdp",
  "active_directory"
]);
const AuthTypeSchema = z.enum(["password", "ssh_key", "token"]);

const CredentialsSchema = z.object({
  password: z.string().max(4096).optional(),
  privateKey: z.string().max(32768).optional(),
  passphrase: z.string().max(1024).optional(),
  token: z.string().max(4096).optional(),
  headerName: z.string().max(128).optional()
});

const AccountPolicySchema = z.object({
  blockedSqlPatterns: z.array(z.string().max(256)).max(50).optional(),
  blockDropDatabase: z.boolean().optional(),
  allowNativeTcp: z.boolean().optional()
});

const DevicePostureRulesSchema = z.object({
  allowedOs: z.array(z.string().max(64)).max(20).optional(),
  minOsVersion: z.string().max(64).optional(),
  requireDiskEncryption: z.boolean().optional(),
  requireFirewall: z.boolean().optional(),
  requireMtlsCert: z.boolean().optional()
});

const DevicePostureSnapshotSchema = z.object({
  os: z.string().max(64).optional(),
  osVersion: z.string().max(64).optional(),
  diskEncrypted: z.boolean().optional(),
  firewallEnabled: z.boolean().optional(),
  mtlsCertValid: z.boolean().optional()
});

const RecordingStorageBodySchema = z.object({
  recordingStorageBackend: z.enum(["db", "object-storage"]),
  recordingStorageType: z.enum(["default", "external", "s3-compatible", "azure-blob"]).nullable().optional(),
  storageAppConnectionId: z.string().uuid().nullable().optional(),
  storageBucket: z.string().trim().max(255).nullable().optional(),
  storageRegion: z.string().trim().max(64).nullable().optional(),
  storageKeyPrefix: z.string().trim().max(255).nullable().optional(),
  recordingRetentionDays: z.number().int().min(1).max(3650).optional()
});

const registerPamRoutes = async (
  server: FastifyZodProvider,
  { authModes, versionTag, hide }: { authModes: AuthMode[]; versionTag: "V1" | "V4"; hide: boolean }
) => {
  const auth = verifyAuth(authModes);

  // Phase 1: Folders
  server.route({
    method: "GET",
    url: "/folders",
    config: { rateLimit: readLimit },
    schema: { hide, operationId: `cePamListFolders${versionTag}` },
    onRequest: auth,
    handler: async (req) => ({ folders: await server.services.pamCe.listFolders(req.actor) })
  });

  server.route({
    method: "POST",
    url: "/folders",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamCreateFolder${versionTag}`,
      body: z.object({
        name: z.string().trim().min(1).max(128),
        description: z.string().trim().max(512).nullable().optional(),
        parentId: z.string().uuid().nullable().optional()
      })
    },
    onRequest: auth,
    handler: async (req) => {
      const folder = await server.services.pamCe.createFolder(req.actor, req.body);
      await server.services.auditLogRecorderService.record(req.actor, {
        event: {
          type: EventType.PAM_FOLDER_CREATE,
          metadata: { folderId: folder.id, name: folder.name, description: folder.description }
        }
      });
      return { folder };
    }
  });

  server.route({
    method: "PATCH",
    url: "/folders/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamUpdateFolder${versionTag}`,
      params: z.object({ id: z.string().uuid() }),
      body: z.object({
        name: z.string().trim().min(1).max(128).optional(),
        description: z.string().trim().max(512).nullable().optional(),
        parentId: z.string().uuid().nullable().optional()
      })
    },
    onRequest: auth,
    handler: async (req) => {
      const folder = await server.services.pamCe.updateFolder(req.actor, req.params.id, req.body);
      await server.services.auditLogRecorderService.record(req.actor, {
        event: {
          type: EventType.PAM_FOLDER_UPDATE,
          metadata: { folderId: folder.id, name: folder.name, description: folder.description }
        }
      });
      return { folder };
    }
  });

  server.route({
    method: "DELETE",
    url: "/folders/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamDeleteFolder${versionTag}`,
      params: z.object({ id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) => {
      const result = await server.services.pamCe.deleteFolder(req.actor, req.params.id);
      await server.services.auditLogRecorderService.record(req.actor, {
        event: { type: EventType.PAM_FOLDER_DELETE, metadata: { folderId: req.params.id, folderName: result.name } }
      });
      return { deleted: result.deleted };
    }
  });

  // Phase 1: Resources & Heartbeat
  server.route({
    method: "GET",
    url: "/resources",
    config: { rateLimit: readLimit },
    schema: { hide, operationId: `cePamListResources${versionTag}` },
    onRequest: auth,
    handler: async (req) => ({
      resources: await server.services.pamCe.listResources(req.actor),
      activeRecordingBackend: await server.services.pamCe.getActiveRecordingBackend(req.actor)
    })
  });

  server.route({
    method: "GET",
    url: "/resources/:id",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `cePamGetResource${versionTag}`,
      params: z.object({ id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) => ({
      resource: await server.services.pamCe.getResource(req.actor, req.params.id)
    })
  });

  server.route({
    method: "POST",
    url: "/resources",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamCreateResource${versionTag}`,
      body: z.object({
        name: z.string().trim().min(1).max(128),
        resourceType: ResourceTypeSchema,
        host: z.string().trim().min(1).max(512),
        port: z.number().int().min(1).max(65535).optional(),
        folderId: z.string().uuid().nullable().optional(),
        connectionConfig: z.record(z.unknown()).optional(),
        caCert: z.string().max(16384).nullable().optional(),
        tlsRejectUnauthorized: z.boolean().optional()
      })
    },
    onRequest: auth,
    handler: async (req) => {
      const resource = await server.services.pamCe.createResource(req.actor, req.body);
      await server.services.auditLogRecorderService.record(req.actor, {
        event: {
          type: EventType.CE_PAM_RESOURCE_CREATE,
          metadata: { resourceId: resource.id, resourceType: resource.resourceType, name: resource.name }
        }
      });
      return { resource };
    }
  });

  server.route({
    method: "PATCH",
    url: "/resources/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamUpdateResource${versionTag}`,
      params: z.object({ id: z.string().uuid() }),
      body: z.object({
        folderId: z.string().uuid().nullable().optional(),
        name: z.string().trim().min(1).max(128).optional(),
        host: z.string().trim().min(1).max(512).optional(),
        port: z.number().int().min(1).max(65535).optional(),
        connectionConfig: z.record(z.unknown()).optional(),
        caCert: z.string().max(16384).nullable().optional(),
        tlsRejectUnauthorized: z.boolean().optional()
      })
    },
    onRequest: auth,
    handler: async (req) => ({
      resource: await server.services.pamCe.updateResource(req.actor, req.params.id, req.body)
    })
  });

  server.route({
    method: "DELETE",
    url: "/resources/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamDeleteResource${versionTag}`,
      params: z.object({ id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) => server.services.pamCe.deleteResource(req.actor, req.params.id)
  });

  server.route({
    method: "POST",
    url: "/resources/:id/heartbeat",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamHeartbeatResource${versionTag}`,
      params: z.object({ id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) => server.services.pamCe.heartbeatResource(req.actor, req.params.id)
  });

  // Phase 1: Accounts & Rotation
  server.route({
    method: "GET",
    url: "/accounts",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `cePamListAccounts${versionTag}`,
      querystring: z.object({ resourceId: z.string().uuid().optional() })
    },
    onRequest: auth,
    handler: async (req) => ({
      accounts: await server.services.pamCe.listAccounts(req.actor, req.query.resourceId)
    })
  });

  server.route({
    method: "POST",
    url: "/accounts",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamCreateAccount${versionTag}`,
      body: z.object({
        resourceId: z.string().uuid(),
        name: z.string().trim().min(1).max(128),
        username: z.string().trim().min(1).max(256),
        authType: AuthTypeSchema.default("password"),
        credentials: CredentialsSchema,
        rotationEnabled: z.boolean().default(false),
        rotationIntervalDays: z.number().int().min(1).max(365).nullable().optional(),
        requireApproval: z.boolean().default(false),
        maxSessionTtlMinutes: z.number().int().min(1).max(1440).default(60),
        policyConfig: AccountPolicySchema.optional()
      })
    },
    onRequest: auth,
    handler: async (req) => {
      const account = await server.services.pamCe.createAccount(req.actor, req.body);
      await server.services.auditLogRecorderService.record(req.actor, {
        event: {
          type: EventType.CE_PAM_ACCOUNT_CREATE,
          metadata: {
            accountId: account.id,
            resourceId: account.resourceId,
            name: account.name,
            username: account.username
          }
        }
      });
      return { account };
    }
  });

  server.route({
    method: "PATCH",
    url: "/accounts/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamUpdateAccount${versionTag}`,
      params: z.object({ id: z.string().uuid() }),
      body: z.object({
        name: z.string().trim().min(1).max(128).optional(),
        username: z.string().trim().min(1).max(256).optional(),
        authType: AuthTypeSchema.optional(),
        credentials: CredentialsSchema.optional(),
        rotationEnabled: z.boolean().optional(),
        rotationIntervalDays: z.number().int().min(1).max(365).nullable().optional(),
        requireApproval: z.boolean().optional(),
        maxSessionTtlMinutes: z.number().int().min(1).max(1440).optional(),
        policyConfig: AccountPolicySchema.optional()
      })
    },
    onRequest: auth,
    handler: async (req) => {
      const account = await server.services.pamCe.updateAccount(req.actor, req.params.id, req.body);
      await server.services.auditLogRecorderService.record(req.actor, {
        event: {
          type: EventType.CE_PAM_ACCOUNT_UPDATE,
          metadata: { accountId: account.id, resourceId: account.resourceId, name: account.name }
        }
      });
      return { account };
    }
  });

  server.route({
    method: "DELETE",
    url: "/accounts/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamDeleteAccount${versionTag}`,
      params: z.object({ id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) => {
      const result = await server.services.pamCe.deleteAccount(req.actor, req.params.id);
      await server.services.auditLogRecorderService.record(req.actor, {
        event: {
          type: EventType.CE_PAM_ACCOUNT_DELETE,
          metadata: { accountId: req.params.id, name: result.name }
        }
      });
      return { deleted: result.deleted };
    }
  });

  server.route({
    method: "POST",
    url: "/accounts/:id/rotate",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamRotateAccount${versionTag}`,
      params: z.object({ id: z.string().uuid() }),
      body: z
        .object({
          newPassword: z.string().min(12).max(128).optional(),
          skipRemoteUpdate: z.boolean().optional()
        })
        .optional()
    },
    onRequest: auth,
    handler: async (req) => {
      const result = await server.services.pamCe.rotateAccount(req.actor, req.params.id, req.body);
      const account = await server.services.pamCe.describeAccount(req.actor, req.params.id);
      await server.services.auditLogRecorderService.record(req.actor, {
        event: {
          type: EventType.PAM_ACCOUNT_ROTATE_CREDENTIALS,
          metadata: {
            accountId: req.params.id,
            accountName: account?.name ?? result.account.name,
            accountType: account?.resourceType ?? "unknown",
            rotationStatus: "success",
            manual: true
          }
        }
      });
      return result;
    }
  });

  // Phase 1: Templates
  server.route({
    method: "GET",
    url: "/templates",
    config: { rateLimit: readLimit },
    schema: { hide, operationId: `cePamListTemplates${versionTag}` },
    onRequest: auth,
    handler: async (req) => ({ templates: await server.services.pamCe.listTemplates(req.actor) })
  });

  server.route({
    method: "POST",
    url: "/templates",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamCreateTemplate${versionTag}`,
      body: z.object({
        name: z.string().trim().min(1).max(128),
        resourceType: ResourceTypeSchema,
        defaults: z.record(z.unknown()).default({})
      })
    },
    onRequest: auth,
    handler: async (req) => {
      const template = await server.services.pamCe.createTemplate(req.actor, req.body);
      await server.services.auditLogRecorderService.record(req.actor, {
        event: {
          type: EventType.PAM_ACCOUNT_TEMPLATE_CREATE,
          metadata: { templateId: template.id, name: template.name, accountType: template.resourceType }
        }
      });
      return { template };
    }
  });

  server.route({
    method: "PATCH",
    url: "/templates/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamUpdateTemplate${versionTag}`,
      params: z.object({ id: z.string().uuid() }),
      body: z.object({
        name: z.string().trim().min(1).max(128).optional(),
        defaults: z.record(z.unknown()).optional()
      })
    },
    onRequest: auth,
    handler: async (req) => {
      const template = await server.services.pamCe.updateTemplate(req.actor, req.params.id, req.body);
      await server.services.auditLogRecorderService.record(req.actor, {
        event: {
          type: EventType.PAM_ACCOUNT_TEMPLATE_UPDATE,
          metadata: { templateId: template.id, name: template.name }
        }
      });
      return { template };
    }
  });

  server.route({
    method: "DELETE",
    url: "/templates/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamDeleteTemplate${versionTag}`,
      params: z.object({ id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) => {
      const result = await server.services.pamCe.deleteTemplate(req.actor, req.params.id);
      await server.services.auditLogRecorderService.record(req.actor, {
        event: {
          type: EventType.PAM_ACCOUNT_TEMPLATE_DELETE,
          metadata: { templateId: req.params.id, name: result.name }
        }
      });
      return { deleted: result.deleted };
    }
  });

  // Phase 2: Session Tickets, Active Sessions, Web SQL & Native TCP
  server.route({
    method: "POST",
    url: "/accounts/:id/session-ticket",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamIssueSessionTicket${versionTag}`,
      params: z.object({ id: z.string().uuid() }),
      body: z
        .object({
          ttlMinutes: z.number().int().min(1).max(1440).optional(),
          devicePosture: DevicePostureSnapshotSchema.optional(),
          enableNativeTcp: z.boolean().optional()
        })
        .optional()
    },
    onRequest: auth,
    handler: async (req) => {
      const result = await server.services.pamCe.issueSessionTicket(req.actor, req.params.id, {
        clientIp: req.realIp,
        ttlMinutes: req.body?.ttlMinutes,
        devicePosture: req.body?.devicePosture,
        enableNativeTcp: req.body?.enableNativeTcp
      });
      const account = await server.services.pamCe.describeAccount(req.actor, result.session.accountId);
      await server.services.auditLogRecorderService.record(req.actor, {
        event: {
          type: EventType.PAM_SESSION_START,
          metadata: {
            sessionId: result.session.id,
            accountId: result.session.accountId,
            accountName: account?.name ?? result.session.accountId
          }
        }
      });
      return result;
    }
  });

  server.route({
    method: "GET",
    url: "/sessions",
    config: { rateLimit: readLimit },
    schema: { hide, operationId: `cePamListSessions${versionTag}` },
    onRequest: auth,
    handler: async (req) => ({ sessions: await server.services.pamCe.listSessions(req.actor) })
  });

  server.route({
    method: "GET",
    url: "/sessions/:id",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `cePamGetSession${versionTag}`,
      params: z.object({ id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) => ({
      session: await server.services.pamCe.getSession(req.actor, req.params.id)
    })
  });

  server.route({
    method: "POST",
    url: "/sessions/:id/terminate",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamTerminateSession${versionTag}`,
      params: z.object({ id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) => {
      const session = await server.services.pamCe.terminateSession(req.actor, req.params.id);
      const account = await server.services.pamCe.describeAccount(req.actor, session.accountId);
      await server.services.auditLogRecorderService.record(req.actor, {
        event: {
          type: EventType.PAM_SESSION_TERMINATE,
          metadata: {
            sessionId: session.id,
            accountId: session.accountId,
            accountName: account?.name ?? session.accountId
          }
        }
      });
      return { session };
    }
  });

  server.route({
    method: "POST",
    url: "/sessions/:id/sql",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamExecuteSessionSql${versionTag}`,
      params: z.object({ id: z.string().uuid() }),
      body: z.object({ sql: z.string().trim().min(1).max(16384) })
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.pamCe.executeSessionSql(req.actor, req.params.id, req.body.sql)
  });

  // Phase 3: Activities, Dual-Storage Recordings & Web Reverse Proxy
  server.route({
    method: "GET",
    url: "/sessions/:id/schema",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `cePamInspectSessionSchema${versionTag}`,
      params: z.object({ id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) => server.services.pamCe.inspectSessionSchema(req.actor, req.params.id)
  });

  server.route({
    method: "GET",
    url: "/sessions/:id/activities",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `cePamListSessionActivities${versionTag}`,
      params: z.object({ id: z.string().uuid() }),
      querystring: z.object({ search: z.string().max(256).optional() })
    },
    onRequest: auth,
    handler: async (req) => ({
      activities: await server.services.pamCe.listSessionActivities(
        req.actor,
        req.params.id,
        req.query.search
      )
    })
  });

  server.route({
    method: "POST",
    url: "/sessions/:id/recording",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamSaveSessionRecording${versionTag}`,
      params: z.object({ id: z.string().uuid() }),
      body: z.object({
        format: z.enum(["asciicast-v2", "sql-log", "web-log", "rdp-frames"]).default("asciicast-v2"),
        content: z.string().min(1),
        durationMs: z.number().int().min(0).optional(),
        preferredBackend: z.enum(["db", "object-storage"]).optional()
      })
    },
    onRequest: auth,
    handler: async (req) => ({
      recording: await server.services.pamCe.saveSessionRecording(req.actor, req.params.id, req.body)
    })
  });

  server.route({
    method: "GET",
    url: "/sessions/:id/recording",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `cePamGetSessionRecording${versionTag}`,
      params: z.object({ id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) => ({
      recording: await server.services.pamCe.getSessionRecording(req.actor, req.params.id)
    })
  });

  server.route({
    method: ["GET", "POST", "PUT", "PATCH", "DELETE"],
    url: "/web-proxy/:sessionId/*",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamWebProxy${versionTag}`,
      params: z.object({ sessionId: z.string().uuid(), "*": z.string().optional() })
    },
    onRequest: auth,
    handler: async (req, res) => {
      const subPath = `/${req.params["*"] ?? ""}`;
      let bodyStr: string | undefined;
      if (req.body !== undefined && req.body !== null) {
        bodyStr = typeof req.body === "string" ? req.body : JSON.stringify(req.body);
      }
      const proxied = await server.services.pamCe.executeWebProxy(req.actor, req.params.sessionId, {
        method: req.method,
        subPath,
        body: bodyStr,
        contentType:
          typeof req.headers["content-type"] === "string" ? req.headers["content-type"] : undefined
      });
      return res.code(proxied.status).header("Content-Type", proxied.contentType).send(proxied.body);
    }
  });

  // Phase 4: Discovery, Device Posture & Audit Reports
  server.route({
    method: "GET",
    url: "/discovery/sources",
    config: { rateLimit: readLimit },
    schema: { hide, operationId: `cePamListDiscoverySources${versionTag}` },
    onRequest: auth,
    handler: async (req) => server.services.pamCe.listDiscoverySources(req.actor)
  });

  server.route({
    method: "POST",
    url: "/discovery/sources",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamCreateDiscoverySource${versionTag}`,
      body: z.object({
        name: z.string().trim().min(1).max(128),
        provider: z.enum(["network", "aws", "gcp", "kubernetes", "ldap"]),
        config: z.record(z.unknown()).default({})
      })
    },
    onRequest: auth,
    handler: async (req) => {
      const source = await server.services.pamCe.createDiscoverySource(req.actor, req.body);
      await server.services.auditLogRecorderService.record(req.actor, {
        event: {
          type: EventType.PAM_DISCOVERY_SOURCE_CREATE,
          metadata: { sourceId: source.id, discoveryType: source.provider, name: source.name }
        }
      });
      return { source };
    }
  });

  server.route({
    method: "DELETE",
    url: "/discovery/sources/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamDeleteDiscoverySource${versionTag}`,
      params: z.object({ id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) => {
      const result = await server.services.pamCe.deleteDiscoverySource(req.actor, req.params.id);
      await server.services.auditLogRecorderService.record(req.actor, {
        event: {
          type: EventType.PAM_DISCOVERY_SOURCE_DELETE,
          metadata: { sourceId: req.params.id, discoveryType: result.provider }
        }
      });
      return { deleted: result.deleted };
    }
  });

  server.route({
    method: "POST",
    url: "/discovery/sources/:id/scan",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamScanDiscoverySource${versionTag}`,
      params: z.object({ id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) => {
      const result = await server.services.pamCe.scanDiscoverySource(req.actor, req.params.id);
      await server.services.auditLogRecorderService.record(req.actor, {
        event: {
          type: EventType.PAM_DISCOVERY_SCAN,
          metadata: {
            sourceId: req.params.id,
            discoveryType: result.provider,
            status: "success",
            triggeredBy: "manual",
            discoveredCount: result.discovered.length
          }
        }
      });
      return { scannedCount: result.scannedCount, discovered: result.discovered };
    }
  });

  server.route({
    method: "POST",
    url: "/discovery/assets/:id/import",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamImportDiscoveredAsset${versionTag}`,
      params: z.object({ id: z.string().uuid() }),
      body: z
        .object({
          folderId: z.string().uuid().nullable().optional(),
          database: z.string().max(128).optional()
        })
        .optional()
    },
    onRequest: auth,
    handler: async (req) => {
      const result = await server.services.pamCe.importDiscoveredAsset(req.actor, req.params.id, req.body);
      await server.services.auditLogRecorderService.record(req.actor, {
        event: {
          type: EventType.PAM_DISCOVERED_ACCOUNT_IMPORT,
          metadata: {
            sourceId: result.asset.sourceId,
            ...(result.resource.folderId ? { folderId: result.resource.folderId } : {}),
            importedCount: 1,
            importedAccounts: [{ discoveredAccountId: result.asset.id, name: result.resource.name }]
          }
        }
      });
      return result;
    }
  });

  server.route({
    method: "GET",
    url: "/device-posture/policies",
    config: { rateLimit: readLimit },
    schema: { hide, operationId: `cePamListPosturePolicies${versionTag}` },
    onRequest: auth,
    handler: async (req) => ({
      policies: await server.services.pamCe.listDevicePosturePolicies(req.actor)
    })
  });

  server.route({
    method: "POST",
    url: "/device-posture/policies",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamCreatePosturePolicy${versionTag}`,
      body: z.object({
        name: z.string().trim().min(1).max(128),
        isActive: z.boolean().default(true),
        rules: DevicePostureRulesSchema
      })
    },
    onRequest: auth,
    handler: async (req) => ({
      policy: await server.services.pamCe.createDevicePosturePolicy(req.actor, req.body)
    })
  });

  server.route({
    method: "PATCH",
    url: "/device-posture/policies/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamUpdatePosturePolicy${versionTag}`,
      params: z.object({ id: z.string().uuid() }),
      body: z.object({
        name: z.string().trim().min(1).max(128).optional(),
        isActive: z.boolean().optional(),
        rules: DevicePostureRulesSchema.optional()
      })
    },
    onRequest: auth,
    handler: async (req) => ({
      policy: await server.services.pamCe.updateDevicePosturePolicy(req.actor, req.params.id, req.body)
    })
  });

  server.route({
    method: "DELETE",
    url: "/device-posture/policies/:id",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamDeletePosturePolicy${versionTag}`,
      params: z.object({ id: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) => server.services.pamCe.deleteDevicePosturePolicy(req.actor, req.params.id)
  });

  server.route({
    method: "GET",
    url: "/reports/sessions",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `cePamExportSessionsReport${versionTag}`,
      querystring: z.object({ format: z.enum(["json", "csv"]).default("json") })
    },
    onRequest: auth,
    handler: async (req, res) => {
      const report = await server.services.pamCe.exportSessionsReport(req.actor, req.query.format);
      if (report.format === "csv") {
        return res
          .header("Content-Type", report.contentType)
          .header("Content-Disposition", 'attachment; filename="pam-sessions-report.csv"')
          .send(report.body);
      }
      return { sessions: report.sessions };
    }
  });

  server.route({
    method: "GET",
    url: "/settings/recording-storage",
    config: { rateLimit: readLimit },
    schema: { hide, operationId: `cePamGetRecordingStorage${versionTag}` },
    onRequest: auth,
    handler: async (req) => ({
      settings: await server.services.pamCe.getRecordingStorageSettings(req.actor)
    })
  });

  server.route({
    method: "PUT",
    url: "/settings/recording-storage",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamUpsertRecordingStorage${versionTag}`,
      body: RecordingStorageBodySchema
    },
    onRequest: auth,
    handler: async (req) => ({
      settings: await server.services.pamCe.upsertRecordingStorageSettings(req.actor, req.body)
    })
  });

  server.route({
    method: "POST",
    url: "/settings/recording-storage/test",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `cePamTestRecordingStorage${versionTag}`,
      body: RecordingStorageBodySchema
    },
    onRequest: auth,
    handler: async (req) => server.services.pamCe.testRecordingStorageSettings(req.actor, req.body)
  });
};

export const registerPamCeV1Router = async (server: FastifyZodProvider) => {
  await registerPamRoutes(server, {
    authModes: [AuthMode.JWT, AuthMode.IDENTITY_ACCESS_TOKEN],
    versionTag: "V1",
    hide: true
  });

  server.route({
    method: "GET",
    url: "/ws/ssh/:sessionId",
    schema: {
      hide: true,
      operationId: "cePamWsSshV1",
      params: z.object({ sessionId: z.string().uuid() }),
      querystring: z.object({ ticket: z.string().min(1) })
    },
    handler: async (_req, reply) => {
      return reply.code(426).send({ message: "WebSocket upgrade required" });
    },
    wsHandler: async (socket: WebSocket, req) => {
      try {
        const claimed = await server.services.pamCe.consumeSessionTicket(req.query.ticket);
        if (claimed.sessionId !== req.params.sessionId) {
          socket.close(1008, "Ticket session mismatch");
          return;
        }
        const target = await server.services.pamCe.resolveSessionTargetForWs(
          claimed.orgId,
          claimed.sessionId
        );
        server.services.pamCe.brokerRuntime.attachWebSocketSshSession({
          sessionId: claimed.sessionId,
          ws: socket,
          resource: target.resource,
          username: target.account.username,
          credentials: target.credentials,
          onRecordingComplete: async (asciicast, durationMs) => {
            await server.services.pamCe.persistWsRecording(
              claimed.orgId,
              claimed.sessionId,
              "asciicast-v2",
              asciicast,
              durationMs
            );
          }
        });
      } catch (err) {
        socket.send(
          JSON.stringify({
            type: "error",
            message: err instanceof Error ? err.message : "SSH WebSocket connection failed"
          })
        );
        socket.close(1008, "Authentication failed");
      }
    }
  });

  server.route({
    method: "GET",
    url: "/ws/rdp/:sessionId",
    schema: {
      hide: true,
      operationId: "cePamWsRdpV1",
      params: z.object({ sessionId: z.string().uuid() }),
      querystring: z.object({ ticket: z.string().min(1) })
    },
    handler: async (_req, reply) => {
      return reply.code(426).send({ message: "WebSocket upgrade required" });
    },
    wsHandler: async (socket: WebSocket, req) => {
      try {
        const claimed = await server.services.pamCe.consumeSessionTicket(req.query.ticket);
        if (claimed.sessionId !== req.params.sessionId) {
          socket.close(1008, "Ticket session mismatch");
          return;
        }
        const target = await server.services.pamCe.resolveSessionTargetForWs(
          claimed.orgId,
          claimed.sessionId
        );
        server.services.pamCe.brokerRuntime.attachWebSocketRdpSession({
          sessionId: claimed.sessionId,
          ws: socket,
          resource: target.resource
        });
      } catch (err) {
        socket.send(
          JSON.stringify({
            type: "error",
            message: err instanceof Error ? err.message : "RDP WebSocket connection failed"
          })
        );
        socket.close(1008, "Authentication failed");
      }
    }
  });

  server.route({
    method: "GET",
    url: "/ws/tcp/:sessionId",
    schema: {
      hide: true,
      operationId: "cePamWsTcpV1",
      params: z.object({ sessionId: z.string().uuid() }),
      querystring: z.object({ ticket: z.string().min(1) })
    },
    handler: async (_req, reply) => {
      return reply.code(426).send({ message: "WebSocket upgrade required" });
    },
    wsHandler: async (socket: WebSocket, req) => {
      try {
        const claimed = await server.services.pamCe.consumeSessionTicket(req.query.ticket);
        if (claimed.sessionId !== req.params.sessionId) {
          socket.close(1008, "Ticket session mismatch");
          return;
        }
        const target = await server.services.pamCe.resolveSessionTargetForWs(
          claimed.orgId,
          claimed.sessionId
        );
        server.services.pamCe.brokerRuntime.attachWebSocketTcpTunnel({
          sessionId: claimed.sessionId,
          ws: socket,
          resource: target.resource
        });
      } catch (err) {
        socket.send(
          JSON.stringify({
            type: "error",
            message: err instanceof Error ? err.message : "TCP WebSocket tunnel failed"
          })
        );
        socket.close(1008, "Authentication failed");
      }
    }
  });
};

export const registerPamCeV4Router = async (server: FastifyZodProvider) => {
  await registerPamRoutes(server, {
    authModes: [AuthMode.JWT, AuthMode.IDENTITY_ACCESS_TOKEN, AuthMode.OAUTH],
    versionTag: "V4",
    hide: false
  });
};
