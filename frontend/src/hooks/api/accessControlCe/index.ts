import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { apiRequest } from "@app/config/request";

export type TCePermissionRule = {
  action: string | string[];
  subject: string | string[];
  conditions?: Record<string, unknown>;
  inverted?: boolean;
};

export type TCeCustomRole = {
  id: string;
  projectId: string | null;
  name: string;
  slug: string;
  description: string | null;
  permissions: TCePermissionRule[];
  createdAt: string;
  updatedAt: string;
};

export type TCeGroup = {
  id: string;
  orgId: string;
  name: string;
  slug: string;
  createdAt: string;
  updatedAt: string;
};

export type TCeGroupMember = {
  id: string;
  memberId: string;
  memberType: "user" | "identity";
  name: string;
  email?: string | null;
  createdAt: string;
};

export type TCePrivilege = {
  id: string;
  projectId: string;
  name: string;
  actorType: "user" | "identity";
  actorId: string;
  isTemporary: boolean;
  temporaryMode: string | null;
  temporaryRange: string | null;
  temporaryAccessStartTime: string | null;
  temporaryAccessEndTime: string | null;
  permissions: TCePermissionRule[];
  createdAt: string;
  updatedAt: string;
};

export type TCeEvaluateResult = {
  allowed: boolean;
  action: string;
  subject: string;
  fields: Record<string, unknown>;
  reason: string;
};

export type TCeRoleAssignment = {
  id: string;
  membershipId: string;
  actorType: "user" | "identity" | "group";
  actorId: string;
  isTemporary: boolean;
  temporaryRange: string | null;
  temporaryAccessStartTime: string | null;
  temporaryAccessEndTime: string | null;
  createdAt: string;
};

export const getCeErrorMessage = (err: unknown, fallback = "Operation failed."): string => {
  if (typeof err === "object" && err !== null) {
    const resp = (err as { response?: { data?: { message?: string } } }).response;
    if (resp?.data?.message) return resp.data.message;
    if ("message" in err && typeof (err as { message?: unknown }).message === "string") {
      return (err as { message: string }).message;
    }
  }
  return fallback;
};

export const ceAccessControlKeys = {
  projectRoles: (projectId: string) => ["ce-ac-project-roles", projectId] as const,
  projectRoleAssignments: (projectId: string, roleId: string) =>
    ["ce-ac-project-role-assignments", projectId, roleId] as const,
  orgRoles: () => ["ce-ac-org-roles"] as const,
  orgRoleAssignments: (roleId: string) => ["ce-ac-org-role-assignments", roleId] as const,
  groups: () => ["ce-ac-groups"] as const,
  groupMembers: (groupId: string) => ["ce-ac-group-members", groupId] as const,
  projectPrivileges: (projectId: string) => ["ce-ac-project-privileges", projectId] as const
};

export const useListCeProjectRoles = (projectId: string) =>
  useQuery({
    enabled: Boolean(projectId),
    queryKey: ceAccessControlKeys.projectRoles(projectId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ roles: TCeCustomRole[] }>(
        `/api/v1/ce/access-control/projects/${projectId}/roles`
      );
      return data.roles;
    }
  });

export const useCreateCeProjectRole = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({
      projectId,
      name,
      slug,
      description,
      permissions
    }: {
      projectId: string;
      name: string;
      slug: string;
      description?: string | null;
      permissions: TCePermissionRule[];
    }) => {
      const { data } = await apiRequest.post<{ role: TCeCustomRole }>(
        `/api/v1/ce/access-control/projects/${projectId}/roles`,
        { name, slug, description, permissions }
      );
      return data.role;
    },
    onSuccess: (_, { projectId }) => {
      queryClient.invalidateQueries({ queryKey: ceAccessControlKeys.projectRoles(projectId) });
    }
  });
};

export const useUpdateCeProjectRole = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({
      projectId,
      roleId,
      name,
      description
    }: {
      projectId: string;
      roleId: string;
      name?: string;
      description?: string | null;
    }) => {
      const { data } = await apiRequest.patch<{ role: TCeCustomRole }>(
        `/api/v1/ce/access-control/projects/${projectId}/roles/${roleId}`,
        { name, description }
      );
      return data.role;
    },
    onSuccess: (_, { projectId }) => {
      queryClient.invalidateQueries({ queryKey: ceAccessControlKeys.projectRoles(projectId) });
    }
  });
};

export const useDeleteCeProjectRole = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({ projectId, roleId }: { projectId: string; roleId: string }) => {
      const { data } = await apiRequest.delete<{ role: TCeCustomRole }>(
        `/api/v1/ce/access-control/projects/${projectId}/roles/${roleId}`
      );
      return data.role;
    },
    onSuccess: (_, { projectId }) => {
      queryClient.invalidateQueries({ queryKey: ceAccessControlKeys.projectRoles(projectId) });
    }
  });
};

export const useListCeProjectRoleAssignments = (projectId: string, roleId: string) =>
  useQuery({
    enabled: Boolean(projectId && roleId),
    queryKey: ceAccessControlKeys.projectRoleAssignments(projectId, roleId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ assignments: TCeRoleAssignment[] }>(
        `/api/v1/ce/access-control/projects/${projectId}/roles/${roleId}/assignments`
      );
      return data.assignments;
    }
  });

export const useAssignCeProjectRole = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({
      projectId,
      roleId,
      actorType,
      actorId,
      isTemporary,
      temporaryRange,
      temporaryAccessStartTime
    }: {
      projectId: string;
      roleId: string;
      actorType: "user" | "identity" | "group";
      actorId: string;
      isTemporary?: boolean;
      temporaryRange?: string | null;
      temporaryAccessStartTime?: string | null;
    }) => {
      const { data } = await apiRequest.post<{ assignment: TCeRoleAssignment }>(
        `/api/v1/ce/access-control/projects/${projectId}/roles/${roleId}/assign`,
        {
          actorType,
          actorId,
          isTemporary: Boolean(isTemporary),
          temporaryRange,
          temporaryAccessStartTime
        }
      );
      return data.assignment;
    },
    onSuccess: (_, { projectId, roleId }) => {
      queryClient.invalidateQueries({
        queryKey: ceAccessControlKeys.projectRoleAssignments(projectId, roleId)
      });
    }
  });
};

export const useUnassignCeProjectRole = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({
      projectId,
      roleId,
      actorType,
      actorId
    }: {
      projectId: string;
      roleId: string;
      actorType: "user" | "identity" | "group";
      actorId: string;
    }) => {
      const { data } = await apiRequest.delete<{ removed: boolean }>(
        `/api/v1/ce/access-control/projects/${projectId}/roles/${roleId}/assign/${actorType}/${actorId}`
      );
      return data;
    },
    onSuccess: (_, { projectId, roleId }) => {
      queryClient.invalidateQueries({
        queryKey: ceAccessControlKeys.projectRoleAssignments(projectId, roleId)
      });
    }
  });
};

export const useListCeOrgRoles = () =>
  useQuery({
    queryKey: ceAccessControlKeys.orgRoles(),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ roles: TCeCustomRole[] }>(
        "/api/v1/ce/access-control/org/roles"
      );
      return data.roles;
    }
  });

export const useCreateCeOrgRole = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({
      name,
      slug,
      description,
      permissions
    }: {
      name: string;
      slug: string;
      description?: string | null;
      permissions: TCePermissionRule[];
    }) => {
      const { data } = await apiRequest.post<{ role: TCeCustomRole }>(
        "/api/v1/ce/access-control/org/roles",
        { name, slug, description, permissions }
      );
      return data.role;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ceAccessControlKeys.orgRoles() });
    }
  });
};

export const useUpdateCeOrgRole = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({
      roleId,
      name,
      description
    }: {
      roleId: string;
      name?: string;
      description?: string | null;
    }) => {
      const { data } = await apiRequest.patch<{ role: TCeCustomRole }>(
        `/api/v1/ce/access-control/org/roles/${roleId}`,
        { name, description }
      );
      return data.role;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ceAccessControlKeys.orgRoles() });
    }
  });
};

export const useDeleteCeOrgRole = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({ roleId }: { roleId: string }) => {
      const { data } = await apiRequest.delete<{ role: TCeCustomRole }>(
        `/api/v1/ce/access-control/org/roles/${roleId}`
      );
      return data.role;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ceAccessControlKeys.orgRoles() });
    }
  });
};

export const useListCeOrgRoleAssignments = (roleId: string) =>
  useQuery({
    enabled: Boolean(roleId),
    queryKey: ceAccessControlKeys.orgRoleAssignments(roleId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ assignments: TCeRoleAssignment[] }>(
        `/api/v1/ce/access-control/org/roles/${roleId}/assignments`
      );
      return data.assignments;
    }
  });

export const useAssignCeOrgRole = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({
      roleId,
      actorType,
      actorId,
      isTemporary,
      temporaryRange,
      temporaryAccessStartTime
    }: {
      roleId: string;
      actorType: "user" | "identity" | "group";
      actorId: string;
      isTemporary?: boolean;
      temporaryRange?: string | null;
      temporaryAccessStartTime?: string | null;
    }) => {
      const { data } = await apiRequest.post<{ assignment: TCeRoleAssignment }>(
        `/api/v1/ce/access-control/org/roles/${roleId}/assign`,
        {
          actorType,
          actorId,
          isTemporary: Boolean(isTemporary),
          temporaryRange,
          temporaryAccessStartTime
        }
      );
      return data.assignment;
    },
    onSuccess: (_, { roleId }) => {
      queryClient.invalidateQueries({ queryKey: ceAccessControlKeys.orgRoleAssignments(roleId) });
    }
  });
};

export const useUnassignCeOrgRole = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({
      roleId,
      actorType,
      actorId
    }: {
      roleId: string;
      actorType: "user" | "identity" | "group";
      actorId: string;
    }) => {
      const { data } = await apiRequest.delete<{ removed: boolean }>(
        `/api/v1/ce/access-control/org/roles/${roleId}/assign/${actorType}/${actorId}`
      );
      return data;
    },
    onSuccess: (_, { roleId }) => {
      queryClient.invalidateQueries({ queryKey: ceAccessControlKeys.orgRoleAssignments(roleId) });
    }
  });
};

export const useListCeGroups = () =>
  useQuery({
    queryKey: ceAccessControlKeys.groups(),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ groups: TCeGroup[] }>(
        "/api/v1/ce/access-control/groups"
      );
      return data.groups;
    }
  });

export const useCreateCeGroup = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({ name, slug }: { name: string; slug: string }) => {
      const { data } = await apiRequest.post<{ group: TCeGroup }>(
        "/api/v1/ce/access-control/groups",
        { name, slug }
      );
      return data.group;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ceAccessControlKeys.groups() });
    }
  });
};

export const useUpdateCeGroup = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({
      groupId,
      name,
      slug
    }: {
      groupId: string;
      name?: string;
      slug?: string;
    }) => {
      const { data } = await apiRequest.patch<{ group: TCeGroup }>(
        `/api/v1/ce/access-control/groups/${groupId}`,
        { name, slug }
      );
      return data.group;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ceAccessControlKeys.groups() });
    }
  });
};

export const useDeleteCeGroup = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({ groupId }: { groupId: string }) => {
      const { data } = await apiRequest.delete<{ group: TCeGroup }>(
        `/api/v1/ce/access-control/groups/${groupId}`
      );
      return data.group;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ceAccessControlKeys.groups() });
    }
  });
};

export const useListCeGroupMembers = (groupId: string) =>
  useQuery({
    enabled: Boolean(groupId),
    queryKey: ceAccessControlKeys.groupMembers(groupId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{
        users: TCeGroupMember[];
        identities: TCeGroupMember[];
      }>(`/api/v1/ce/access-control/groups/${groupId}/members`);
      return data;
    }
  });

export const useAddCeGroupMember = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({
      groupId,
      memberType,
      memberId
    }: {
      groupId: string;
      memberType: "user" | "identity";
      memberId: string;
    }) => {
      const { data } = await apiRequest.post<{ id: string }>(
        `/api/v1/ce/access-control/groups/${groupId}/members`,
        { memberType, memberId }
      );
      return data;
    },
    onSuccess: (_, { groupId }) => {
      queryClient.invalidateQueries({ queryKey: ceAccessControlKeys.groupMembers(groupId) });
    }
  });
};

export const useRemoveCeGroupMember = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({
      groupId,
      memberType,
      memberId
    }: {
      groupId: string;
      memberType: "user" | "identity";
      memberId: string;
    }) => {
      const { data } = await apiRequest.delete<{ removed: boolean }>(
        `/api/v1/ce/access-control/groups/${groupId}/members/${memberType}/${memberId}`
      );
      return data;
    },
    onSuccess: (_, { groupId }) => {
      queryClient.invalidateQueries({ queryKey: ceAccessControlKeys.groupMembers(groupId) });
    }
  });
};

export const useListCeProjectPrivileges = (projectId: string) =>
  useQuery({
    enabled: Boolean(projectId),
    queryKey: ceAccessControlKeys.projectPrivileges(projectId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ privileges: TCePrivilege[] }>(
        `/api/v1/ce/access-control/projects/${projectId}/privileges`
      );
      return data.privileges;
    }
  });

export const useCreateCeProjectPrivilege = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({
      projectId,
      actorType,
      actorId,
      name,
      isTemporary,
      temporaryRange,
      temporaryAccessStartTime,
      permissions
    }: {
      projectId: string;
      actorType: "user" | "identity";
      actorId: string;
      name: string;
      isTemporary: boolean;
      temporaryRange?: string | null;
      temporaryAccessStartTime?: string | null;
      permissions: TCePermissionRule[];
    }) => {
      const { data } = await apiRequest.post<{ privilege: TCePrivilege }>(
        `/api/v1/ce/access-control/projects/${projectId}/privileges`,
        {
          actorType,
          actorId,
          name,
          isTemporary,
          temporaryRange,
          temporaryAccessStartTime,
          permissions
        }
      );
      return data.privilege;
    },
    onSuccess: (_, { projectId }) => {
      queryClient.invalidateQueries({
        queryKey: ceAccessControlKeys.projectPrivileges(projectId)
      });
    }
  });
};

export const useUpdateCeProjectPrivilege = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({
      projectId,
      privilegeId,
      name
    }: {
      projectId: string;
      privilegeId: string;
      name?: string;
    }) => {
      const { data } = await apiRequest.patch<{ privilege: TCePrivilege }>(
        `/api/v1/ce/access-control/projects/${projectId}/privileges/${privilegeId}`,
        { name }
      );
      return data.privilege;
    },
    onSuccess: (_, { projectId }) => {
      queryClient.invalidateQueries({
        queryKey: ceAccessControlKeys.projectPrivileges(projectId)
      });
    }
  });
};

export const useDeleteCeProjectPrivilege = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({
      projectId,
      privilegeId
    }: {
      projectId: string;
      privilegeId: string;
    }) => {
      const { data } = await apiRequest.delete<{ privilege: TCePrivilege }>(
        `/api/v1/ce/access-control/projects/${projectId}/privileges/${privilegeId}`
      );
      return data.privilege;
    },
    onSuccess: (_, { projectId }) => {
      queryClient.invalidateQueries({
        queryKey: ceAccessControlKeys.projectPrivileges(projectId)
      });
    }
  });
};

export const useEvaluateCeProjectPermission = () =>
  useMutation({
    mutationFn: async ({
      projectId,
      action,
      subject,
      fields
    }: {
      projectId: string;
      action: string;
      subject: string;
      fields?: Record<string, unknown>;
    }) => {
      const { data } = await apiRequest.post<TCeEvaluateResult>(
        `/api/v1/ce/access-control/projects/${projectId}/evaluate`,
        { action, subject, fields }
      );
      return data;
    }
  });
