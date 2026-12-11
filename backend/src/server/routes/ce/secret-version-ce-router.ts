import { z } from "zod";

import { EventType } from "@app/domains/platform/audit-log/ce/module";
import { AuthMode } from "@app/lib/auth/actor-types";
import { NotFoundError } from "@app/lib/errors";
import { readLimit, writeLimit } from "@app/server/config/rateLimiter";
import { verifyAuth } from "@app/server/plugins/auth/verify-auth";

import { secretRawSchema } from "../sanitizedSchemas";

const SecretIdParamSchema = z.object({
  secretId: z.string().uuid()
});

const VersionIdParamSchema = z.object({
  versionId: z.string().uuid()
});

const ProjectIdParamSchema = z.object({
  projectId: z.string().trim().min(1).max(36)
});

const ListVersionsQuerySchema = z.object({
  offset: z.coerce.number().int().min(0).default(0),
  limit: z.coerce.number().int().min(1).max(1000).default(20)
});

const DiffQuerySchema = z.object({
  fromVersion: z.coerce.number().int().min(1),
  toVersion: z.coerce.number().int().min(1)
});

const RetentionPolicyBodySchema = z.object({
  maxVersions: z.number().int().min(1).max(1000).nullable(),
  retentionDays: z.number().int().min(1).max(3650).nullable()
});

const PitrListQuerySchema = z.object({
  envSlug: z.string().trim().min(1),
  secretPath: z.string().default("/"),
  limit: z.coerce.number().int().min(1).max(100).default(25),
  offset: z.coerce.number().int().min(0).default(0),
  search: z.string().trim().max(256).optional(),
  sort: z.enum(["asc", "desc"]).default("desc"),
  authorId: z.string().trim().max(255).optional(),
  authorType: z.string().trim().max(64).optional()
});

const PitrAuthorsQuerySchema = PitrListQuerySchema.pick({ envSlug: true, secretPath: true });

const SecretVersionItemSchema = secretRawSchema.omit({ secretValue: true }).extend({
  isRedacted: z.boolean(),
  redactedByActor: z
    .object({
      username: z.string().nullable(),
      email: z.string().nullable().optional(),
      projectMembershipId: z.string().uuid().nullable().optional()
    })
    .nullable()
    .optional(),
  redactedAt: z.date().nullable(),
  redactedByUserId: z.string().uuid().nullable(),
  secretValueHidden: z.boolean()
});

const DiffSideSchema = z.object({
  version: z.number().int(),
  key: z.string(),
  value: z.string().nullable(),
  comment: z.string(),
  skipMultilineEncoding: z.boolean(),
  tags: z.string().array(),
  isRedacted: z.boolean(),
  secretValueHidden: z.boolean(),
  createdAt: z.date()
});

const DiffResponseSchema = z.object({
  diff: z.object({
    secretId: z.string(),
    fromVersion: z.number().int(),
    toVersion: z.number().int(),
    keyChanged: z.boolean(),
    valueChanged: z.boolean(),
    commentChanged: z.boolean(),
    skipMultilineEncodingChanged: z.boolean(),
    tagsChanged: z.boolean(),
    from: DiffSideSchema,
    to: DiffSideSchema,
    addedTags: z.string().array(),
    removedTags: z.string().array()
  })
});

const RollbackResponseSchema = z.object({
  secret: z.object({
    id: z.string(),
    version: z.number().int(),
    secretKey: z.string(),
    secretComment: z.string().nullable().optional(),
    skipMultilineEncoding: z.boolean().nullable().optional()
  }),
  restoredFromVersion: z.number().int()
});

const RetentionPolicyResponseSchema = z.object({
  retentionPolicy: z.object({
    projectId: z.string(),
    maxVersions: z.number().int().nullable(),
    retentionDays: z.number().int().nullable(),
    updatedAt: z.date().nullable()
  })
});

const RedactResponseSchema = z.object({
  secretVersion: z.object({
    id: z.string(),
    version: z.number().int(),
    isRedacted: z.boolean(),
    redactedAt: z.date().nullable(),
    redactedByUserId: z.string().nullable()
  })
});

export const registerSecretVersionCeV1Router = async (server: FastifyZodProvider) => {
  const auth = verifyAuth([AuthMode.JWT, AuthMode.OAUTH]);

  server.route({
    method: "GET",
    url: "/secret-versions/:secretId",
    config: { rateLimit: readLimit },
    schema: {
      operationId: "ceListSecretVersionsV1",
      params: SecretIdParamSchema,
      querystring: ListVersionsQuerySchema,
      response: {
        200: z.object({ secretVersions: SecretVersionItemSchema.array() })
      }
    },
    onRequest: auth,
    handler: async (req) => {
      const secretVersions = await server.services.secret.getSecretVersions({
        actor: req.actor,
        secretId: req.params.secretId,
        offset: req.query.offset,
        limit: req.query.limit
      });
      return { secretVersions };
    }
  });

  server.route({
    method: "GET",
    url: "/secret-versions/:secretId/value/:version",
    config: { rateLimit: readLimit },
    schema: {
      operationId: "ceGetSecretVersionValueV1",
      params: SecretIdParamSchema.extend({ version: z.coerce.number().int().min(1) }),
      response: {
        200: z.object({ value: z.string() })
      }
    },
    onRequest: auth,
    handler: async (req) => {
      const [secretVersion] = await server.services.secret.getSecretVersions({
        actor: req.actor,
        secretId: req.params.secretId,
        secretVersions: [String(req.params.version)]
      });
      if (!secretVersion) {
        throw new NotFoundError({
          message: `Secret version ${req.params.version} for secret '${req.params.secretId}' not found`
        });
      }
      await server.services.auditLogRecorderService.record(req.actor, { event: {
          type: EventType.DASHBOARD_GET_SECRET_VERSION_VALUE,
          metadata: {
            secretId: req.params.secretId,
            version: String(req.params.version)
          }
        }, projectId: secretVersion.workspace });
      return { value: secretVersion.secretValue };
    }
  });

  server.route({
    method: "GET",
    url: "/secret-versions/:secretId/diff",
    config: { rateLimit: readLimit },
    schema: {
      operationId: "ceDiffSecretVersionsV1",
      params: SecretIdParamSchema,
      querystring: DiffQuerySchema,
      response: { 200: DiffResponseSchema }
    },
    onRequest: auth,
    handler: async (req) => {
      const diff = await server.services.secretVersionCe.diffSecretVersions({
        actor: req.actor,
        secretId: req.params.secretId,
        fromVersion: req.query.fromVersion,
        toVersion: req.query.toVersion
      });
      return { diff };
    }
  });

  server.route({
    method: "POST",
    url: "/secret-versions/:secretId/rollback",
    config: { rateLimit: writeLimit },
    schema: {
      operationId: "ceRollbackSecretVersionV1",
      params: SecretIdParamSchema,
      body: z.object({
        version: z.number().int().min(1),
        allowRedacted: z.boolean().default(false)
      }),
      response: { 200: RollbackResponseSchema }
    },
    onRequest: auth,
    handler: async (req) => {
      const result = await server.services.secretVersionCe.rollbackSecretVersion({
        actor: req.actor,
        secretId: req.params.secretId,
        version: req.body.version,
        allowRedacted: req.body.allowRedacted
      });
      await server.services.auditLogRecorderService.record(req.actor, { event: {
          type: EventType.UPDATE_SECRET,
          metadata: {
            environment: result.environment,
            secretPath: result.secretPath,
            secretId: result.secret.id,
            secretKey: result.secret.secretKey,
            secretVersion: result.secret.version
          }
        }, projectId: result.projectId });
      return {
        secret: result.secret,
        restoredFromVersion: result.restoredFromVersion
      };
    }
  });

  server.route({
    method: "DELETE",
    url: "/secret-versions/:versionId/redact-value",
    config: { rateLimit: writeLimit },
    schema: {
      operationId: "ceRedactSecretVersionValueV1",
      params: VersionIdParamSchema,
      response: { 200: RedactResponseSchema }
    },
    onRequest: auth,
    handler: async (req) => {
      const redacted = await server.services.secret.redactSecretVersionValue({
        actor: req.actor,
        versionId: req.params.versionId
      });
      await server.services.auditLogRecorderService.record(req.actor, { event: {
          type: EventType.UPDATE_SECRET,
          metadata: {
            environment: redacted.environment,
            secretPath: redacted.secretPath,
            secretId: redacted.secretId,
            secretKey: redacted.secretKey,
            secretVersion: redacted.secretVersion.version
          }
        }, projectId: redacted.projectId });
      return {
        secretVersion: {
          id: redacted.secretVersion.id,
          version: redacted.secretVersion.version,
          isRedacted: Boolean(redacted.secretVersion.isRedacted),
          redactedAt: redacted.secretVersion.redactedAt ?? null,
          redactedByUserId: redacted.secretVersion.redactedByUserId ?? null
        }
      };
    }
  });

  server.route({
    method: "GET",
    url: "/projects/:projectId/secret-version-retention",
    config: { rateLimit: readLimit },
    schema: {
      operationId: "ceGetSecretVersionRetentionPolicyV1",
      params: ProjectIdParamSchema,
      response: { 200: RetentionPolicyResponseSchema }
    },
    onRequest: auth,
    handler: async (req) => {
      const retentionPolicy = await server.services.secretVersionCe.getRetentionPolicy({
        actor: req.actor,
        projectId: req.params.projectId
      });
      return { retentionPolicy };
    }
  });

  server.route({
    method: "PUT",
    url: "/projects/:projectId/secret-version-retention",
    config: { rateLimit: writeLimit },
    schema: {
      operationId: "ceUpsertSecretVersionRetentionPolicyV1",
      params: ProjectIdParamSchema,
      body: RetentionPolicyBodySchema,
      response: { 200: RetentionPolicyResponseSchema }
    },
    onRequest: auth,
    handler: async (req) => {
      const retentionPolicy = await server.services.secretVersionCe.upsertRetentionPolicy({
        actor: req.actor,
        projectId: req.params.projectId,
        maxVersions: req.body.maxVersions,
        retentionDays: req.body.retentionDays
      });
      await server.services.auditLogRecorderService.record(req.actor, {
        event: {
          type: EventType.CE_SECRET_VERSION_RETENTION_UPDATE,
          metadata: { maxVersions: req.body.maxVersions, retentionDays: req.body.retentionDays }
        },
        projectId: req.params.projectId
      });
      return { retentionPolicy };
    }
  });

  server.route({
    method: "GET",
    url: "/projects/:projectId/pitr/commits",
    config: { rateLimit: readLimit },
    schema: {
      operationId: "ceListPitrCommitsV1",
      params: ProjectIdParamSchema,
      querystring: PitrListQuerySchema
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.secretVersionCe.listPitrCommits({
        actor: req.actor,
        projectId: req.params.projectId,
        envSlug: req.query.envSlug,
        secretPath: req.query.secretPath,
        limit: req.query.limit,
        offset: req.query.offset,
        search: req.query.search,
        sort: req.query.sort,
        authorFilter: { actorId: req.query.authorId, actorType: req.query.authorType }
      })
  });

  server.route({
    method: "GET",
    url: "/projects/:projectId/pitr/authors",
    config: { rateLimit: readLimit },
    schema: {
      operationId: "ceListPitrAuthorsV1",
      params: ProjectIdParamSchema,
      querystring: PitrAuthorsQuerySchema
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.secretVersionCe.listPitrAuthors({
        actor: req.actor,
        projectId: req.params.projectId,
        envSlug: req.query.envSlug,
        secretPath: req.query.secretPath
      })
  });

  server.route({
    method: "GET",
    url: "/projects/:projectId/pitr/commits/:commitId",
    config: { rateLimit: readLimit },
    schema: {
      operationId: "ceGetPitrCommitDetailV1",
      params: ProjectIdParamSchema.extend({ commitId: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.secretVersionCe.getPitrCommitDetail({
        actor: req.actor,
        projectId: req.params.projectId,
        commitId: req.params.commitId
      })
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/pitr/commits/:commitId/rollback",
    config: { rateLimit: writeLimit },
    schema: {
      operationId: "ceRollbackPitrCommitV1",
      params: ProjectIdParamSchema.extend({ commitId: z.string().uuid() }),
      body: z
        .object({
          mode: z.enum(["to_commit", "revert_commit"]).default("to_commit"),
          scope: z.enum(["folder", "environment_recursive"]).default("folder"),
          message: z.string().max(256).optional()
        })
        .optional()
    },
    onRequest: auth,
    handler: async (req) => {
      const result = await server.services.secretVersionCe.rollbackPitrCommit({
        actor: req.actor,
        projectId: req.params.projectId,
        commitId: req.params.commitId,
        mode: req.body?.mode ?? "to_commit",
        scope: req.body?.scope ?? "folder",
        message: req.body?.message
      });
      await server.services.auditLogRecorderService.record(req.actor, { event: {
          type: EventType.CE_PITR_ROLLBACK,
          metadata: {
            commitId: req.params.commitId,
            mode: req.body?.mode ?? "to_commit",
            scope: req.body?.scope ?? "folder",
            environment: result.envSlug,
            secretPath: result.secretPath,
            restoredCount: result.restoredCount
          }
        }, projectId: req.params.projectId });
      return result;
    }
  });
};

export const registerSecretVersionCeV4Router = async (server: FastifyZodProvider) => {
  const auth = verifyAuth([AuthMode.JWT, AuthMode.IDENTITY_ACCESS_TOKEN, AuthMode.OAUTH]);

  server.route({
    method: "GET",
    url: "/secrets/:secretId/versions",
    config: { rateLimit: readLimit },
    schema: {
      hide: false,
      operationId: "ceListSecretVersionsV4",
      params: SecretIdParamSchema,
      querystring: ListVersionsQuerySchema,
      response: {
        200: z.object({ secretVersions: SecretVersionItemSchema.array() })
      }
    },
    onRequest: auth,
    handler: async (req) => {
      const secretVersions = await server.services.secret.getSecretVersions({
        actor: req.actor,
        secretId: req.params.secretId,
        offset: req.query.offset,
        limit: req.query.limit
      });
      return { secretVersions };
    }
  });

  server.route({
    method: "GET",
    url: "/secrets/:secretId/versions/:version/value",
    config: { rateLimit: readLimit },
    schema: {
      hide: false,
      operationId: "ceGetSecretVersionValueV4",
      params: SecretIdParamSchema.extend({ version: z.coerce.number().int().min(1) }),
      response: {
        200: z.object({ value: z.string() })
      }
    },
    onRequest: auth,
    handler: async (req) => {
      const [secretVersion] = await server.services.secret.getSecretVersions({
        actor: req.actor,
        secretId: req.params.secretId,
        secretVersions: [String(req.params.version)]
      });
      if (!secretVersion) {
        throw new NotFoundError({
          message: `Secret version ${req.params.version} for secret '${req.params.secretId}' not found`
        });
      }
      await server.services.auditLogRecorderService.record(req.actor, { event: {
          type: EventType.DASHBOARD_GET_SECRET_VERSION_VALUE,
          metadata: {
            secretId: req.params.secretId,
            version: String(req.params.version)
          }
        }, projectId: secretVersion.workspace });
      return { value: secretVersion.secretValue };
    }
  });

  server.route({
    method: "GET",
    url: "/secrets/:secretId/versions/diff",
    config: { rateLimit: readLimit },
    schema: {
      hide: false,
      operationId: "ceDiffSecretVersionsV4",
      params: SecretIdParamSchema,
      querystring: DiffQuerySchema,
      response: { 200: DiffResponseSchema }
    },
    onRequest: auth,
    handler: async (req) => {
      const diff = await server.services.secretVersionCe.diffSecretVersions({
        actor: req.actor,
        secretId: req.params.secretId,
        fromVersion: req.query.fromVersion,
        toVersion: req.query.toVersion
      });
      return { diff };
    }
  });

  server.route({
    method: "POST",
    url: "/secrets/:secretId/versions/:version/rollback",
    config: { rateLimit: writeLimit },
    schema: {
      hide: false,
      operationId: "ceRollbackSecretVersionV4",
      params: SecretIdParamSchema.extend({ version: z.coerce.number().int().min(1) }),
      body: z
        .object({
          allowRedacted: z.boolean().default(false)
        })
        .default({ allowRedacted: false }),
      response: { 200: RollbackResponseSchema }
    },
    onRequest: auth,
    handler: async (req) => {
      const result = await server.services.secretVersionCe.rollbackSecretVersion({
        actor: req.actor,
        secretId: req.params.secretId,
        version: req.params.version,
        allowRedacted: req.body.allowRedacted
      });
      await server.services.auditLogRecorderService.record(req.actor, { event: {
          type: EventType.UPDATE_SECRET,
          metadata: {
            environment: result.environment,
            secretPath: result.secretPath,
            secretId: result.secret.id,
            secretKey: result.secret.secretKey,
            secretVersion: result.secret.version
          }
        }, projectId: result.projectId });
      return {
        secret: result.secret,
        restoredFromVersion: result.restoredFromVersion
      };
    }
  });

  server.route({
    method: "DELETE",
    url: "/secrets/versions/:versionId/redact-value",
    config: { rateLimit: writeLimit },
    schema: {
      hide: false,
      operationId: "ceRedactSecretVersionValueV4",
      params: VersionIdParamSchema,
      response: { 200: RedactResponseSchema }
    },
    onRequest: auth,
    handler: async (req) => {
      const redacted = await server.services.secret.redactSecretVersionValue({
        actor: req.actor,
        versionId: req.params.versionId
      });
      await server.services.auditLogRecorderService.record(req.actor, { event: {
          type: EventType.UPDATE_SECRET,
          metadata: {
            environment: redacted.environment,
            secretPath: redacted.secretPath,
            secretId: redacted.secretId,
            secretKey: redacted.secretKey,
            secretVersion: redacted.secretVersion.version
          }
        }, projectId: redacted.projectId });
      return {
        secretVersion: {
          id: redacted.secretVersion.id,
          version: redacted.secretVersion.version,
          isRedacted: Boolean(redacted.secretVersion.isRedacted),
          redactedAt: redacted.secretVersion.redactedAt ?? null,
          redactedByUserId: redacted.secretVersion.redactedByUserId ?? null
        }
      };
    }
  });

  server.route({
    method: "GET",
    url: "/projects/:projectId/secret-version-retention",
    config: { rateLimit: readLimit },
    schema: {
      hide: false,
      operationId: "ceGetSecretVersionRetentionPolicyV4",
      params: ProjectIdParamSchema,
      response: { 200: RetentionPolicyResponseSchema }
    },
    onRequest: auth,
    handler: async (req) => {
      const retentionPolicy = await server.services.secretVersionCe.getRetentionPolicy({
        actor: req.actor,
        projectId: req.params.projectId
      });
      return { retentionPolicy };
    }
  });

  server.route({
    method: "PUT",
    url: "/projects/:projectId/secret-version-retention",
    config: { rateLimit: writeLimit },
    schema: {
      hide: false,
      operationId: "ceUpsertSecretVersionRetentionPolicyV4",
      params: ProjectIdParamSchema,
      body: RetentionPolicyBodySchema,
      response: { 200: RetentionPolicyResponseSchema }
    },
    onRequest: auth,
    handler: async (req) => {
      const retentionPolicy = await server.services.secretVersionCe.upsertRetentionPolicy({
        actor: req.actor,
        projectId: req.params.projectId,
        maxVersions: req.body.maxVersions,
        retentionDays: req.body.retentionDays
      });
      await server.services.auditLogRecorderService.record(req.actor, {
        event: {
          type: EventType.CE_SECRET_VERSION_RETENTION_UPDATE,
          metadata: { maxVersions: req.body.maxVersions, retentionDays: req.body.retentionDays }
        },
        projectId: req.params.projectId
      });
      return { retentionPolicy };
    }
  });

  server.route({
    method: "GET",
    url: "/projects/:projectId/pitr/commits",
    config: { rateLimit: readLimit },
    schema: {
      hide: false,
      operationId: "ceListPitrCommitsV4",
      params: ProjectIdParamSchema,
      querystring: PitrListQuerySchema
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.secretVersionCe.listPitrCommits({
        actor: req.actor,
        projectId: req.params.projectId,
        envSlug: req.query.envSlug,
        secretPath: req.query.secretPath,
        limit: req.query.limit,
        offset: req.query.offset,
        search: req.query.search,
        sort: req.query.sort,
        authorFilter: { actorId: req.query.authorId, actorType: req.query.authorType }
      })
  });

  server.route({
    method: "GET",
    url: "/projects/:projectId/pitr/authors",
    config: { rateLimit: readLimit },
    schema: {
      hide: false,
      operationId: "ceListPitrAuthorsV4",
      params: ProjectIdParamSchema,
      querystring: PitrAuthorsQuerySchema
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.secretVersionCe.listPitrAuthors({
        actor: req.actor,
        projectId: req.params.projectId,
        envSlug: req.query.envSlug,
        secretPath: req.query.secretPath
      })
  });

  server.route({
    method: "GET",
    url: "/projects/:projectId/pitr/commits/:commitId",
    config: { rateLimit: readLimit },
    schema: {
      hide: false,
      operationId: "ceGetPitrCommitDetailV4",
      params: ProjectIdParamSchema.extend({ commitId: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.secretVersionCe.getPitrCommitDetail({
        actor: req.actor,
        projectId: req.params.projectId,
        commitId: req.params.commitId
      })
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/pitr/commits/:commitId/rollback",
    config: { rateLimit: writeLimit },
    schema: {
      hide: false,
      operationId: "ceRollbackPitrCommitV4",
      params: ProjectIdParamSchema.extend({ commitId: z.string().uuid() }),
      body: z
        .object({
          mode: z.enum(["to_commit", "revert_commit"]).default("to_commit"),
          scope: z.enum(["folder", "environment_recursive"]).default("folder"),
          message: z.string().max(256).optional()
        })
        .optional()
    },
    onRequest: auth,
    handler: async (req) => {
      const result = await server.services.secretVersionCe.rollbackPitrCommit({
        actor: req.actor,
        projectId: req.params.projectId,
        commitId: req.params.commitId,
        mode: req.body?.mode ?? "to_commit",
        scope: req.body?.scope ?? "folder",
        message: req.body?.message
      });
      await server.services.auditLogRecorderService.record(req.actor, {
        event: {
          type: EventType.CE_PITR_ROLLBACK,
          metadata: {
            commitId: req.params.commitId,
            mode: result.mode,
            scope: result.scope,
            environment: result.envSlug,
            secretPath: result.secretPath,
            restoredCount: result.restoredCount
          }
        },
        projectId: req.params.projectId
      });
      return result;
    }
  });
};
