import { z } from "zod";

import { EventType } from "@app/ee/services/audit-log/audit-log-types";
import { AuthMode } from "@app/lib/auth/actor-types";
import { readLimit, writeLimit } from "@app/server/config/rateLimiter";
import { verifyAuth } from "@app/server/plugins/auth/verify-auth";

const ProjectIdParamSchema = z.object({
  projectId: z.string().trim().min(1).max(36)
});

const RoleIdParamSchema = ProjectIdParamSchema.extend({
  roleId: z.string().uuid()
});

const RoleAssignmentParamSchema = RoleIdParamSchema.extend({
  actorType: z.enum(["user", "identity", "group"]),
  actorId: z.string().uuid()
});

const RoleAssignmentResponseSchema = z.object({
  id: z.string().uuid(),
  membershipId: z.string().uuid(),
  actorType: z.enum(["user", "identity", "group"]),
  actorId: z.string().uuid(),
  isTemporary: z.boolean(),
  temporaryRange: z.string().nullable(),
  temporaryAccessStartTime: z.date().nullable(),
  temporaryAccessEndTime: z.date().nullable(),
  createdAt: z.date()
});

const GroupIdParamSchema = z.object({
  groupId: z.string().uuid()
});

const GroupMemberParamSchema = GroupIdParamSchema.extend({
  memberType: z.enum(["user", "identity"]),
  memberId: z.string().uuid()
});

const PrivilegeIdParamSchema = ProjectIdParamSchema.extend({
  privilegeId: z.string().uuid()
});

const PermissionRuleSchema = z.object({
  action: z.union([z.string().trim().min(1).max(64), z.string().trim().min(1).max(64).array().min(1).max(64)]),
  subject: z.union([z.string().trim().min(1).max(64), z.string().trim().min(1).max(64).array().min(1).max(64)]),
  conditions: z.record(z.unknown()).optional(),
  inverted: z.boolean().optional()
});

const CustomRoleResponseSchema = z.object({
  id: z.string().uuid(),
  projectId: z.string().nullable(),
  name: z.string(),
  slug: z.string(),
  description: z.string().nullable(),
  permissions: z.unknown().array(),
  createdAt: z.date(),
  updatedAt: z.date()
});

const GroupResponseSchema = z.object({
  id: z.string().uuid(),
  orgId: z.string().uuid(),
  name: z.string(),
  slug: z.string(),
  createdAt: z.date(),
  updatedAt: z.date()
});

const GroupMemberSummarySchema = z.object({
  id: z.string().uuid(),
  memberId: z.string().uuid(),
  memberType: z.enum(["user", "identity"]),
  name: z.string(),
  email: z.string().nullable().optional(),
  createdAt: z.date()
});

const PrivilegeResponseSchema = z.object({
  id: z.string().uuid(),
  projectId: z.string(),
  name: z.string(),
  actorType: z.enum(["user", "identity"]),
  actorId: z.string().uuid(),
  isTemporary: z.boolean(),
  temporaryMode: z.string().nullable(),
  temporaryRange: z.string().nullable(),
  temporaryAccessStartTime: z.date().nullable(),
  temporaryAccessEndTime: z.date().nullable(),
  permissions: z.unknown().array(),
  createdAt: z.date(),
  updatedAt: z.date()
});

const registerAccessControlCeRoutes = async (
  server: FastifyZodProvider,
  { authModes, versionTag, hide }: { authModes: AuthMode[]; versionTag: "V1" | "V4"; hide: boolean }
) => {
  const auth = verifyAuth(authModes);

  server.route({
    method: "GET",
    url: "/projects/:projectId/roles",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceListProjectRoles${versionTag}`,
      params: ProjectIdParamSchema,
      response: { 200: z.object({ roles: CustomRoleResponseSchema.array() }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const roles = await server.services.accessControlCe.listProjectRoles({
        actor: req.actor,
        projectId: req.params.projectId
      });
      return { roles };
    }
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/roles",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceCreateProjectRole${versionTag}`,
      params: ProjectIdParamSchema,
      body: z.object({
        name: z.string().trim().min(1).max(64),
        slug: z.string().trim().min(1).max(64),
        description: z.string().trim().max(500).nullable().optional(),
        permissions: PermissionRuleSchema.array().min(1).max(200)
      }),
      response: { 200: z.object({ role: CustomRoleResponseSchema }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const role = await server.services.accessControlCe.createProjectRole({
        actor: req.actor,
        projectId: req.params.projectId,
        ...req.body
      });
      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: req.actor.orgId,
        projectId: req.params.projectId,
        event: {
          type: EventType.UPDATE_PROJECT,
          metadata: {
            name: `ce-role:create:${role.name}`,
            slug: role.slug
          }
        }
      });
      return { role };
    }
  });

  server.route({
    method: "PATCH",
    url: "/projects/:projectId/roles/:roleId",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceUpdateProjectRole${versionTag}`,
      params: RoleIdParamSchema,
      body: z.object({
        name: z.string().trim().min(1).max(64).optional(),
        slug: z.string().trim().min(1).max(64).optional(),
        description: z.string().trim().max(500).nullable().optional(),
        permissions: PermissionRuleSchema.array().min(1).max(200).optional()
      }),
      response: { 200: z.object({ role: CustomRoleResponseSchema }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const role = await server.services.accessControlCe.updateProjectRole({
        actor: req.actor,
        projectId: req.params.projectId,
        roleId: req.params.roleId,
        ...req.body
      });
      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: req.actor.orgId,
        projectId: req.params.projectId,
        event: {
          type: EventType.UPDATE_PROJECT,
          metadata: {
            name: `ce-role:update:${role.name}`,
            slug: role.slug
          }
        }
      });
      return { role };
    }
  });

  server.route({
    method: "DELETE",
    url: "/projects/:projectId/roles/:roleId",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceDeleteProjectRole${versionTag}`,
      params: RoleIdParamSchema,
      response: { 200: z.object({ role: CustomRoleResponseSchema }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const role = await server.services.accessControlCe.deleteProjectRole({
        actor: req.actor,
        projectId: req.params.projectId,
        roleId: req.params.roleId
      });
      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: req.actor.orgId,
        projectId: req.params.projectId,
        event: {
          type: EventType.UPDATE_PROJECT,
          metadata: {
            name: `ce-role:delete:${role.name}`,
            slug: role.slug
          }
        }
      });
      return { role };
    }
  });

  server.route({
    method: "GET",
    url: "/projects/:projectId/roles/:roleId/assignments",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceListProjectRoleAssignments${versionTag}`,
      params: RoleIdParamSchema,
      response: { 200: z.object({ assignments: RoleAssignmentResponseSchema.array() }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const assignments = await server.services.accessControlCe.listProjectRoleAssignments({
        actor: req.actor,
        projectId: req.params.projectId,
        roleId: req.params.roleId
      });
      return { assignments };
    }
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/roles/:roleId/assign",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAssignProjectRole${versionTag}`,
      params: RoleIdParamSchema,
      body: z.object({
        actorType: z.enum(["user", "identity", "group"]),
        actorId: z.string().uuid(),
        isTemporary: z.boolean().default(false),
        temporaryRange: z.string().trim().max(32).nullable().optional(),
        temporaryAccessStartTime: z.coerce.date().nullable().optional()
      }),
      response: { 200: z.object({ assignment: RoleAssignmentResponseSchema }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const assignment = await server.services.accessControlCe.assignProjectRole({
        actor: req.actor,
        projectId: req.params.projectId,
        roleId: req.params.roleId,
        ...req.body
      });
      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: req.actor.orgId,
        projectId: req.params.projectId,
        event: {
          type: EventType.UPDATE_PROJECT,
          metadata: {
            name: `ce-role:assign:${assignment.roleSlug}`,
            description: `${assignment.actorType}:${assignment.actorId}`
          }
        }
      });
      return { assignment };
    }
  });

  server.route({
    method: "DELETE",
    url: "/projects/:projectId/roles/:roleId/assign/:actorType/:actorId",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceUnassignProjectRole${versionTag}`,
      params: RoleAssignmentParamSchema,
      response: { 200: z.object({ removed: z.boolean() }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const result = await server.services.accessControlCe.unassignProjectRole({
        actor: req.actor,
        projectId: req.params.projectId,
        roleId: req.params.roleId,
        actorType: req.params.actorType,
        actorId: req.params.actorId
      });
      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: req.actor.orgId,
        projectId: req.params.projectId,
        event: {
          type: EventType.UPDATE_PROJECT,
          metadata: {
            name: `ce-role:unassign:${result.roleSlug}`,
            description: `${req.params.actorType}:${req.params.actorId}`
          }
        }
      });
      return { removed: result.removed };
    }
  });

  server.route({
    method: "GET",
    url: "/org/roles",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceListOrgRoles${versionTag}`,
      response: { 200: z.object({ roles: CustomRoleResponseSchema.array() }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const roles = await server.services.accessControlCe.listOrgRoles({ actor: req.actor });
      return { roles };
    }
  });

  server.route({
    method: "POST",
    url: "/org/roles",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceCreateOrgRole${versionTag}`,
      body: z.object({
        name: z.string().trim().min(1).max(64),
        slug: z.string().trim().min(1).max(64),
        description: z.string().trim().max(500).nullable().optional(),
        permissions: PermissionRuleSchema.array().min(1).max(200)
      }),
      response: { 200: z.object({ role: CustomRoleResponseSchema }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const role = await server.services.accessControlCe.createOrgRole({
        actor: req.actor,
        ...req.body
      });
      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: req.actor.orgId,
        event: {
          type: EventType.UPDATE_ORG,
          metadata: {
            name: `ce-org-role:create:${role.slug}`
          }
        }
      });
      return { role };
    }
  });

  server.route({
    method: "PATCH",
    url: "/org/roles/:roleId",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceUpdateOrgRole${versionTag}`,
      params: z.object({ roleId: z.string().uuid() }),
      body: z.object({
        name: z.string().trim().min(1).max(64).optional(),
        slug: z.string().trim().min(1).max(64).optional(),
        description: z.string().trim().max(500).nullable().optional(),
        permissions: PermissionRuleSchema.array().min(1).max(200).optional()
      }),
      response: { 200: z.object({ role: CustomRoleResponseSchema }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const role = await server.services.accessControlCe.updateOrgRole({
        actor: req.actor,
        roleId: req.params.roleId,
        ...req.body
      });
      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: req.actor.orgId,
        event: {
          type: EventType.UPDATE_ORG,
          metadata: {
            name: `ce-org-role:update:${role.slug}`
          }
        }
      });
      return { role };
    }
  });

  server.route({
    method: "DELETE",
    url: "/org/roles/:roleId",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceDeleteOrgRole${versionTag}`,
      params: z.object({ roleId: z.string().uuid() }),
      response: { 200: z.object({ role: CustomRoleResponseSchema }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const role = await server.services.accessControlCe.deleteOrgRole({
        actor: req.actor,
        roleId: req.params.roleId
      });
      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: req.actor.orgId,
        event: {
          type: EventType.UPDATE_ORG,
          metadata: {
            name: `ce-org-role:delete:${role.slug}`
          }
        }
      });
      return { role };
    }
  });

  server.route({
    method: "GET",
    url: "/org/roles/:roleId/assignments",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceListOrgRoleAssignments${versionTag}`,
      params: z.object({ roleId: z.string().uuid() }),
      response: { 200: z.object({ assignments: RoleAssignmentResponseSchema.array() }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const assignments = await server.services.accessControlCe.listOrgRoleAssignments({
        actor: req.actor,
        roleId: req.params.roleId
      });
      return { assignments };
    }
  });

  server.route({
    method: "POST",
    url: "/org/roles/:roleId/assign",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAssignOrgRole${versionTag}`,
      params: z.object({ roleId: z.string().uuid() }),
      body: z.object({
        actorType: z.enum(["user", "identity", "group"]),
        actorId: z.string().uuid(),
        isTemporary: z.boolean().default(false),
        temporaryRange: z.string().trim().max(32).nullable().optional(),
        temporaryAccessStartTime: z.coerce.date().nullable().optional()
      }),
      response: { 200: z.object({ assignment: RoleAssignmentResponseSchema }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const assignment = await server.services.accessControlCe.assignOrgRole({
        actor: req.actor,
        roleId: req.params.roleId,
        ...req.body
      });
      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: req.actor.orgId,
        event: {
          type: EventType.UPDATE_ORG,
          metadata: {
            name: `ce-org-role:assign:${assignment.roleSlug}`
          }
        }
      });
      return { assignment };
    }
  });

  server.route({
    method: "DELETE",
    url: "/org/roles/:roleId/assign/:actorType/:actorId",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceUnassignOrgRole${versionTag}`,
      params: z.object({
        roleId: z.string().uuid(),
        actorType: z.enum(["user", "identity", "group"]),
        actorId: z.string().uuid()
      }),
      response: { 200: z.object({ removed: z.boolean() }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const result = await server.services.accessControlCe.unassignOrgRole({
        actor: req.actor,
        roleId: req.params.roleId,
        actorType: req.params.actorType,
        actorId: req.params.actorId
      });
      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: req.actor.orgId,
        event: {
          type: EventType.UPDATE_ORG,
          metadata: {
            name: `ce-org-role:unassign:${result.roleSlug}`
          }
        }
      });
      return { removed: result.removed };
    }
  });

  server.route({
    method: "GET",
    url: "/groups",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceListGroups${versionTag}`,
      response: { 200: z.object({ groups: GroupResponseSchema.array() }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const groups = await server.services.accessControlCe.listGroups({ actor: req.actor });
      return { groups };
    }
  });

  server.route({
    method: "POST",
    url: "/groups",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceCreateGroup${versionTag}`,
      body: z.object({
        name: z.string().trim().min(1).max(64),
        slug: z.string().trim().min(1).max(64)
      }),
      response: { 200: z.object({ group: GroupResponseSchema }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const group = await server.services.accessControlCe.createGroup({
        actor: req.actor,
        name: req.body.name,
        slug: req.body.slug
      });
      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: req.actor.orgId,
        event: {
          type: EventType.CREATE_GROUP,
          metadata: {
            groupId: group.id,
            name: group.name,
            slug: group.slug,
            role: "no-access"
          }
        }
      });
      return { group };
    }
  });

  server.route({
    method: "PATCH",
    url: "/groups/:groupId",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceUpdateGroup${versionTag}`,
      params: GroupIdParamSchema,
      body: z.object({
        name: z.string().trim().min(1).max(64).optional(),
        slug: z.string().trim().min(1).max(64).optional()
      }),
      response: { 200: z.object({ group: GroupResponseSchema }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const group = await server.services.accessControlCe.updateGroup({
        actor: req.actor,
        groupId: req.params.groupId,
        ...req.body
      });
      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: req.actor.orgId,
        event: {
          type: EventType.UPDATE_GROUP,
          metadata: {
            groupId: group.id,
            name: group.name,
            slug: group.slug
          }
        }
      });
      return { group };
    }
  });

  server.route({
    method: "DELETE",
    url: "/groups/:groupId",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceDeleteGroup${versionTag}`,
      params: GroupIdParamSchema,
      response: { 200: z.object({ group: GroupResponseSchema }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const group = await server.services.accessControlCe.deleteGroup({
        actor: req.actor,
        groupId: req.params.groupId
      });
      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: req.actor.orgId,
        event: {
          type: EventType.DELETE_GROUP,
          metadata: {
            groupId: group.id,
            name: group.name,
            slug: group.slug
          }
        }
      });
      return { group };
    }
  });

  server.route({
    method: "GET",
    url: "/groups/:groupId/members",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceListGroupMembers${versionTag}`,
      params: GroupIdParamSchema,
      response: {
        200: z.object({
          users: GroupMemberSummarySchema.array(),
          identities: GroupMemberSummarySchema.array()
        })
      }
    },
    onRequest: auth,
    handler: async (req) => {
      return server.services.accessControlCe.listGroupMembers({
        actor: req.actor,
        groupId: req.params.groupId
      });
    }
  });

  server.route({
    method: "POST",
    url: "/groups/:groupId/members",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceAddGroupMember${versionTag}`,
      params: GroupIdParamSchema,
      body: z.object({
        memberType: z.enum(["user", "identity"]),
        memberId: z.string().uuid()
      }),
      response: { 200: z.object({ id: z.string().uuid() }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const result = await server.services.accessControlCe.addGroupMember({
        actor: req.actor,
        groupId: req.params.groupId,
        memberType: req.body.memberType,
        memberId: req.body.memberId
      });
      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: req.actor.orgId,
        event: {
          type: EventType.UPDATE_GROUP,
          metadata: {
            groupId: req.params.groupId,
            name: result.groupName,
            slug: result.groupSlug
          }
        }
      });
      return { id: result.id };
    }
  });

  server.route({
    method: "DELETE",
    url: "/groups/:groupId/members/:memberType/:memberId",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceRemoveGroupMember${versionTag}`,
      params: GroupMemberParamSchema,
      response: { 200: z.object({ removed: z.boolean() }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const result = await server.services.accessControlCe.removeGroupMember({
        actor: req.actor,
        groupId: req.params.groupId,
        memberType: req.params.memberType,
        memberId: req.params.memberId
      });
      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: req.actor.orgId,
        event: {
          type: EventType.UPDATE_GROUP,
          metadata: {
            groupId: req.params.groupId,
            name: result.groupName,
            slug: result.groupSlug
          }
        }
      });
      return { removed: result.removed };
    }
  });

  server.route({
    method: "GET",
    url: "/projects/:projectId/privileges",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceListProjectPrivileges${versionTag}`,
      params: ProjectIdParamSchema,
      querystring: z.object({
        actorType: z.enum(["user", "identity"]).optional(),
        actorId: z.string().uuid().optional()
      }),
      response: { 200: z.object({ privileges: PrivilegeResponseSchema.array() }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const privileges = await server.services.accessControlCe.listProjectPrivileges({
        actor: req.actor,
        projectId: req.params.projectId,
        actorType: req.query.actorType,
        actorId: req.query.actorId
      });
      return { privileges };
    }
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/privileges",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceCreateProjectPrivilege${versionTag}`,
      params: ProjectIdParamSchema,
      body: z.object({
        actorType: z.enum(["user", "identity"]),
        actorId: z.string().uuid(),
        name: z.string().trim().min(1).max(64),
        isTemporary: z.boolean().default(false),
        temporaryRange: z.string().trim().max(32).nullable().optional(),
        temporaryAccessStartTime: z.coerce.date().nullable().optional(),
        permissions: PermissionRuleSchema.array().min(1).max(200)
      }),
      response: { 200: z.object({ privilege: PrivilegeResponseSchema }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const privilege = await server.services.accessControlCe.createProjectPrivilege({
        actor: req.actor,
        projectId: req.params.projectId,
        ...req.body
      });
      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: req.actor.orgId,
        projectId: req.params.projectId,
        event: {
          type: EventType.UPDATE_PROJECT,
          metadata: {
            name: `ce-privilege:create:${privilege.name}`,
            description: `${privilege.actorType}:${privilege.actorId}`
          }
        }
      });
      return { privilege };
    }
  });

  server.route({
    method: "PATCH",
    url: "/projects/:projectId/privileges/:privilegeId",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceUpdateProjectPrivilege${versionTag}`,
      params: PrivilegeIdParamSchema,
      body: z.object({
        name: z.string().trim().min(1).max(64).optional(),
        isTemporary: z.boolean().optional(),
        temporaryRange: z.string().trim().max(32).nullable().optional(),
        temporaryAccessStartTime: z.coerce.date().nullable().optional(),
        permissions: PermissionRuleSchema.array().min(1).max(200).optional()
      }),
      response: { 200: z.object({ privilege: PrivilegeResponseSchema }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const privilege = await server.services.accessControlCe.updateProjectPrivilege({
        actor: req.actor,
        projectId: req.params.projectId,
        privilegeId: req.params.privilegeId,
        ...req.body
      });
      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: req.actor.orgId,
        projectId: req.params.projectId,
        event: {
          type: EventType.UPDATE_PROJECT,
          metadata: {
            name: `ce-privilege:update:${privilege.name}`,
            description: `${privilege.actorType}:${privilege.actorId}`
          }
        }
      });
      return { privilege };
    }
  });

  server.route({
    method: "DELETE",
    url: "/projects/:projectId/privileges/:privilegeId",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceDeleteProjectPrivilege${versionTag}`,
      params: PrivilegeIdParamSchema,
      response: { 200: z.object({ privilege: PrivilegeResponseSchema }) }
    },
    onRequest: auth,
    handler: async (req) => {
      const privilege = await server.services.accessControlCe.deleteProjectPrivilege({
        actor: req.actor,
        projectId: req.params.projectId,
        privilegeId: req.params.privilegeId
      });
      await server.services.auditLog.createAuditLog({
        ...req.auditLogInfo,
        orgId: req.actor.orgId,
        projectId: req.params.projectId,
        event: {
          type: EventType.UPDATE_PROJECT,
          metadata: {
            name: `ce-privilege:delete:${privilege.name}`,
            description: `${privilege.actorType}:${privilege.actorId}`
          }
        }
      });
      return { privilege };
    }
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/evaluate",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceEvaluateProjectPermission${versionTag}`,
      params: ProjectIdParamSchema,
      body: z.object({
        action: z.string().trim().min(1).max(64),
        subject: z.string().trim().min(1).max(64),
        fields: z.record(z.unknown()).optional()
      }),
      response: {
        200: z.object({
          allowed: z.boolean(),
          action: z.string(),
          subject: z.string(),
          fields: z.record(z.unknown()),
          reason: z.string()
        })
      }
    },
    onRequest: auth,
    handler: async (req) => {
      return server.services.accessControlCe.evaluateProjectPermission({
        actor: req.actor,
        projectId: req.params.projectId,
        action: req.body.action,
        subject: req.body.subject,
        fields: req.body.fields
      });
    }
  });

  // Approval Policies & Requests & Access Grants (Stage 2 v2.1)
  server.route({
    method: "GET",
    url: "/projects/:projectId/approval-policies",
    config: { rateLimit: readLimit },
    schema: { hide, operationId: `ceListApprovalPolicies${versionTag}`, params: ProjectIdParamSchema },
    onRequest: auth,
    handler: async (req) => ({
      policies: await server.services.accessApprovalCe.listPolicies(req.actor, req.params.projectId)
    })
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/approval-policies",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceCreateApprovalPolicy${versionTag}`,
      params: ProjectIdParamSchema,
      body: z.object({
        name: z.string().trim().min(1).max(128),
        policyType: z.enum(["secret_access", "secret_change"]),
        envSlug: z.string().trim().min(1).max(64),
        secretPath: z.string().max(256).optional(),
        approverUserIds: z.array(z.string().uuid()).default([]),
        approverGroupIds: z.array(z.string().uuid()).optional(),
        approvalsRequired: z.number().int().min(1).max(20).optional(),
        allowSelfApproval: z.boolean().optional(),
        enforcementLevel: z.enum(["hard", "soft"]).optional(),
        bypassForMachineIdentities: z.boolean().optional(),
        isActive: z.boolean().optional()
      })
    },
    onRequest: auth,
    handler: async (req) => ({
      policy: await server.services.accessApprovalCe.createPolicy(req.actor, req.params.projectId, req.body)
    })
  });

  server.route({
    method: "PATCH",
    url: "/projects/:projectId/approval-policies/:policyId",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceUpdateApprovalPolicy${versionTag}`,
      params: ProjectIdParamSchema.extend({ policyId: z.string().uuid() }),
      body: z.object({
        name: z.string().trim().min(1).max(128).optional(),
        envSlug: z.string().trim().min(1).max(64).optional(),
        secretPath: z.string().max(256).optional(),
        approverUserIds: z.array(z.string().uuid()).optional(),
        approverGroupIds: z.array(z.string().uuid()).optional(),
        approvalsRequired: z.number().int().min(1).max(20).optional(),
        allowSelfApproval: z.boolean().optional(),
        enforcementLevel: z.enum(["hard", "soft"]).optional(),
        bypassForMachineIdentities: z.boolean().optional(),
        isActive: z.boolean().optional()
      })
    },
    onRequest: auth,
    handler: async (req) => ({
      policy: await server.services.accessApprovalCe.updatePolicy(
        req.actor,
        req.params.projectId,
        req.params.policyId,
        req.body
      )
    })
  });

  server.route({
    method: "DELETE",
    url: "/projects/:projectId/approval-policies/:policyId",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceDeleteApprovalPolicy${versionTag}`,
      params: ProjectIdParamSchema.extend({ policyId: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.accessApprovalCe.deletePolicy(req.actor, req.params.projectId, req.params.policyId)
  });

  server.route({
    method: "GET",
    url: "/projects/:projectId/approval-requests",
    config: { rateLimit: readLimit },
    schema: {
      hide,
      operationId: `ceListApprovalRequests${versionTag}`,
      params: ProjectIdParamSchema,
      querystring: z.object({
        status: z.enum(["open", "approved", "rejected", "merged", "expired"]).optional(),
        requestType: z.enum(["secret_access", "secret_change"]).optional()
      })
    },
    onRequest: auth,
    handler: async (req) => ({
      requests: await server.services.accessApprovalCe.listRequests(
        req.actor,
        req.params.projectId,
        req.query
      )
    })
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/approval-requests",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceCreateApprovalRequest${versionTag}`,
      params: ProjectIdParamSchema,
      body: z.object({
        policyId: z.string().uuid(),
        justification: z.string().max(1000).optional(),
        isTemporary: z.boolean().optional(),
        ttlMinutes: z.number().int().min(1).max(43200).nullable().optional(),
        commits: z.array(z.record(z.unknown())).optional()
      })
    },
    onRequest: auth,
    handler: async (req) => ({
      request: await server.services.accessApprovalCe.createRequest(
        req.actor,
        req.params.projectId,
        req.body
      )
    })
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/approval-requests/:requestId/review",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceReviewApprovalRequest${versionTag}`,
      params: ProjectIdParamSchema.extend({ requestId: z.string().uuid() }),
      body: z.object({
        decision: z.enum(["approved", "rejected"]),
        comment: z.string().max(1000).optional()
      })
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.accessApprovalCe.reviewRequest(
        req.actor,
        req.params.projectId,
        req.params.requestId,
        req.body
      )
  });

  server.route({
    method: "POST",
    url: "/projects/:projectId/approval-requests/:requestId/merge",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceMergeApprovalRequest${versionTag}`,
      params: ProjectIdParamSchema.extend({ requestId: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.accessApprovalCe.mergeRequest(
        req.actor,
        req.params.projectId,
        req.params.requestId
      )
  });

  server.route({
    method: "GET",
    url: "/projects/:projectId/access-grants",
    config: { rateLimit: readLimit },
    schema: { hide, operationId: `ceListAccessGrants${versionTag}`, params: ProjectIdParamSchema },
    onRequest: auth,
    handler: async (req) => ({
      grants: await server.services.accessApprovalCe.listGrants(req.actor, req.params.projectId)
    })
  });

  server.route({
    method: "DELETE",
    url: "/projects/:projectId/access-grants/:grantId",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceRevokeAccessGrant${versionTag}`,
      params: ProjectIdParamSchema.extend({ grantId: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.accessApprovalCe.revokeGrant(req.actor, req.params.projectId, req.params.grantId)
  });

  // Organization Additional Privileges (Stage 2 v2.1)
  server.route({
    method: "GET",
    url: "/org/additional-privileges",
    config: { rateLimit: readLimit },
    schema: { hide, operationId: `ceListOrgAdditionalPrivileges${versionTag}` },
    onRequest: auth,
    handler: async (req) => ({
      privileges: await server.services.accessApprovalCe.listOrgAdditionalPrivileges(req.actor)
    })
  });

  server.route({
    method: "POST",
    url: "/org/additional-privileges",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceCreateOrgAdditionalPrivilege${versionTag}`,
      body: z.object({
        actorType: z.enum(["user", "identity"]),
        actorId: z.string().uuid(),
        slug: z.string().trim().min(1).max(64),
        permissions: z.array(PermissionRuleSchema).min(1).max(200),
        isTemporary: z.boolean().optional(),
        temporaryRange: z.string().max(32).nullable().optional()
      })
    },
    onRequest: auth,
    handler: async (req) => ({
      privilege: await server.services.accessApprovalCe.createOrgAdditionalPrivilege(req.actor, req.body)
    })
  });

  server.route({
    method: "DELETE",
    url: "/org/additional-privileges/:privilegeId",
    config: { rateLimit: writeLimit },
    schema: {
      hide,
      operationId: `ceDeleteOrgAdditionalPrivilege${versionTag}`,
      params: z.object({ privilegeId: z.string().uuid() })
    },
    onRequest: auth,
    handler: async (req) =>
      server.services.accessApprovalCe.deleteOrgAdditionalPrivilege(req.actor, req.params.privilegeId)
  });
};

export const registerAccessControlCeV1Router = async (server: FastifyZodProvider) => {
  await registerAccessControlCeRoutes(server, {
    authModes: [AuthMode.JWT, AuthMode.OAUTH],
    versionTag: "V1",
    hide: true
  });
};

export const registerAccessControlCeV4Router = async (server: FastifyZodProvider) => {
  await registerAccessControlCeRoutes(server, {
    authModes: [AuthMode.JWT, AuthMode.IDENTITY_ACCESS_TOKEN, AuthMode.OAUTH],
    versionTag: "V4",
    hide: false
  });
};
