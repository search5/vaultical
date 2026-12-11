import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Trash2Icon, UserPlusIcon } from "lucide-react";

import { createNotification } from "@app/components/notifications";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Field,
  FieldLabel,
  IconButton,
  Input
} from "@app/components/v3";
import {
  OrgPermissionActions,
  OrgPermissionGroupActions,
  OrgPermissionSubjects,
  useOrgPermission,
  useUser
} from "@app/context";
import {
  useCeOrgAdditionalPrivileges,
  useCreateCeOrgAdditionalPrivilege,
  useDeleteCeOrgAdditionalPrivilege
} from "@app/hooks/api/orgAdditionalPrivilegeCe";
import {
  getCeErrorMessage,
  useAddCeGroupMember,
  useAssignCeOrgRole,
  useCreateCeGroup,
  useCreateCeOrgRole,
  useDeleteCeGroup,
  useDeleteCeOrgRole,
  useListCeGroupMembers,
  useListCeGroups,
  useListCeOrgRoleAssignments,
  useListCeOrgRoles,
  useRemoveCeGroupMember,
  useUnassignCeOrgRole,
  useUpdateCeGroup,
  useUpdateCeOrgRole
} from "@app/hooks/api/accessControlCe";

export const OrgCeGroupsSection = () => {
  const { t } = useTranslation();
  const { user } = useUser();
  const { permission } = useOrgPermission();

  const canCreateGroup = permission.can(
    OrgPermissionGroupActions.Create,
    OrgPermissionSubjects.Groups
  );
  const canEditGroup = permission.can(OrgPermissionGroupActions.Edit, OrgPermissionSubjects.Groups);
  const canDeleteGroup = permission.can(
    OrgPermissionGroupActions.Delete,
    OrgPermissionSubjects.Groups
  );

  const { data: groups = [] } = useListCeGroups();
  const { mutateAsync: createGroup, isPending: isCreating } = useCreateCeGroup();
  const { mutateAsync: updateGroup } = useUpdateCeGroup();
  const { mutateAsync: deleteGroup } = useDeleteCeGroup();
  const { mutateAsync: addMember } = useAddCeGroupMember();
  const { mutateAsync: removeMember } = useRemoveCeGroupMember();

  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [editingGroupId, setEditingGroupId] = useState<string | null>(null);
  const [editingGroupName, setEditingGroupName] = useState("");
  const [selectedGroupId, setSelectedGroupId] = useState("");
  const [memberTypeInput, setMemberTypeInput] = useState<"user" | "identity">("user");
  const [memberIdInput, setMemberIdInput] = useState("");
  const { data: members } = useListCeGroupMembers(selectedGroupId);

  const handleCreateGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim() || !slug.trim()) return;
    try {
      const created = await createGroup({ name: name.trim(), slug: slug.trim() });
      setName("");
      setSlug("");
      setSelectedGroupId(created.id);
      createNotification({
        type: "success",
        text: t("ce.orgGroups.groupCreated", {
          name: created.name,
          defaultValue: "Group '{{name}}' created."
        })
      });
    } catch (err) {
      createNotification({
        type: "error",
        text: getCeErrorMessage(
          err,
          t("ce.orgGroups.createGroupFailed", { defaultValue: "Failed to create group." })
        )
      });
    }
  };

  return (
    <Card className="mt-6" data-testid="ce-org-groups-section">
      <CardHeader>
        <CardTitle>{t("ce.orgGroups.title", { defaultValue: "CE Organization Groups" })}</CardTitle>
        <CardDescription>
          {t("ce.orgGroups.description", {
            defaultValue: "Manage organization groups and user or machine identity memberships."
          })}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <form onSubmit={handleCreateGroup} className="grid max-w-xl grid-cols-1 gap-3 sm:grid-cols-3">
          <Field>
            <FieldLabel htmlFor="ce-group-name">
              {t("ce.orgGroups.groupNameLabel", { defaultValue: "Group Name" })}
            </FieldLabel>
            <Input
              id="ce-group-name"
              placeholder={t("ce.orgGroups.groupNamePlaceholder", {
                defaultValue: "Platform Engineering"
              })}
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </Field>
          <Field>
            <FieldLabel htmlFor="ce-group-slug">
              {t("ce.orgGroups.groupSlugLabel", { defaultValue: "Group Slug" })}
            </FieldLabel>
            <Input
              id="ce-group-slug"
              placeholder={t("ce.orgGroups.groupSlugPlaceholder", { defaultValue: "platform-eng" })}
              value={slug}
              onChange={(e) => setSlug(e.target.value)}
            />
          </Field>
          <div className="flex items-end">
            <Button type="submit" isPending={isCreating} isDisabled={!canCreateGroup}>
              {t("ce.orgGroups.createGroupButton", { defaultValue: "Create Group" })}
            </Button>
          </div>
        </form>

        <div className="space-y-2" data-testid="ce-groups-list">
          {groups.map((group) => (
            <div
              key={group.id}
              className="flex items-center justify-between gap-2 rounded-md border border-border px-3 py-2 text-sm"
            >
              {editingGroupId === group.id ? (
                <div className="flex items-center gap-2">
                  <Input
                    value={editingGroupName}
                    onChange={(e) => setEditingGroupName(e.target.value)}
                    className="h-8 w-44"
                  />
                  <Button
                    size="xs"
                    onClick={async () => {
                      if (!editingGroupName.trim()) return;
                      try {
                        await updateGroup({ groupId: group.id, name: editingGroupName.trim() });
                        setEditingGroupId(null);
                        createNotification({
                          type: "success",
                          text: t("ce.orgGroups.groupUpdated", {
                            slug: group.slug,
                            defaultValue: "Updated group {{slug}}."
                          })
                        });
                      } catch (err) {
                        createNotification({
                          type: "error",
                          text: getCeErrorMessage(
                            err,
                            t("ce.orgGroups.updateGroupFailed", {
                              defaultValue: "Failed to update group."
                            })
                          )
                        });
                      }
                    }}
                  >
                    {t("ce.common.save", { defaultValue: "Save" })}
                  </Button>
                </div>
              ) : (
                <button
                  type="button"
                  className="flex items-center gap-2 text-left"
                  onClick={() => setSelectedGroupId(group.id)}
                >
                  <span className="font-medium">{group.name}</span>
                  <Badge variant="neutral">{group.slug}</Badge>
                </button>
              )}
              <div className="flex items-center gap-1">
                {canEditGroup && (
                  <Button
                    variant="ghost"
                    size="xs"
                    onClick={() => {
                      setEditingGroupId(group.id);
                      setEditingGroupName(group.name);
                    }}
                  >
                    {t("ce.common.rename", { defaultValue: "Rename" })}
                  </Button>
                )}
                {canEditGroup && user?.id && (
                  <IconButton
                    variant="ghost"
                    size="xs"
                    aria-label={t("ce.orgGroups.addCurrentUserAria", {
                      slug: group.slug,
                      defaultValue: "Add current user to {{slug}}"
                    })}
                    onClick={async () => {
                      try {
                        await addMember({
                          groupId: group.id,
                          memberType: "user",
                          memberId: user.id
                        });
                        setSelectedGroupId(group.id);
                        createNotification({
                          type: "success",
                          text: t("ce.orgGroups.addedCurrentUser", {
                            slug: group.slug,
                            defaultValue: "Added current user to {{slug}}."
                          })
                        });
                      } catch (err) {
                        createNotification({
                          type: "error",
                          text: getCeErrorMessage(
                            err,
                            t("ce.orgGroups.addMemberFailed", {
                              defaultValue: "Failed to add member."
                            })
                          )
                        });
                      }
                    }}
                  >
                    <UserPlusIcon />
                  </IconButton>
                )}
                {canDeleteGroup && (
                  <IconButton
                    variant="ghost"
                    size="xs"
                    aria-label={t("ce.orgGroups.deleteGroupAria", {
                      slug: group.slug,
                      defaultValue: "Delete group {{slug}}"
                    })}
                    onClick={async () => {
                      try {
                        await deleteGroup({ groupId: group.id });
                        if (selectedGroupId === group.id) setSelectedGroupId("");
                        createNotification({
                          type: "success",
                          text: t("ce.orgGroups.groupDeleted", {
                            slug: group.slug,
                            defaultValue: "Deleted group {{slug}}."
                          })
                        });
                      } catch (err) {
                        createNotification({
                          type: "error",
                          text: getCeErrorMessage(
                            err,
                            t("ce.orgGroups.deleteGroupFailed", {
                              defaultValue: "Failed to delete group."
                            })
                          )
                        });
                      }
                    }}
                  >
                    <Trash2Icon />
                  </IconButton>
                )}
              </div>
            </div>
          ))}
        </div>

        {selectedGroupId && members && (
          <div className="space-y-3 rounded-md border border-border p-3 text-sm" data-testid="ce-group-members">
            <div className="font-medium">
              {t("ce.orgGroups.membersTitle", { defaultValue: "Group Members" })}
            </div>
            {canEditGroup && (
              <form
                className="flex flex-wrap items-end gap-2"
                onSubmit={async (e) => {
                  e.preventDefault();
                  if (!memberIdInput.trim()) return;
                  try {
                    await addMember({
                      groupId: selectedGroupId,
                      memberType: memberTypeInput,
                      memberId: memberIdInput.trim()
                    });
                    setMemberIdInput("");
                    createNotification({
                      type: "success",
                      text: t("ce.orgGroups.memberAdded", {
                        defaultValue: "Member added to group."
                      })
                    });
                  } catch (err) {
                    createNotification({
                      type: "error",
                      text: getCeErrorMessage(
                        err,
                        t("ce.orgGroups.addMemberFailed", {
                          defaultValue: "Failed to add member."
                        })
                      )
                    });
                  }
                }}
              >
                <select
                  aria-label={t("ce.orgGroups.memberTypeAria", { defaultValue: "Member type" })}
                  className="h-9 rounded-md border border-border bg-container px-2 text-sm text-foreground"
                  value={memberTypeInput}
                  onChange={(e) => setMemberTypeInput(e.target.value as "user" | "identity")}
                >
                  <option value="user">{t("ce.common.user", { defaultValue: "User" })}</option>
                  <option value="identity">
                    {t("ce.common.identity", { defaultValue: "Identity" })}
                  </option>
                </select>
                <Input
                  placeholder={t("ce.orgGroups.memberUuidPlaceholder", {
                    defaultValue: "Member UUID"
                  })}
                  value={memberIdInput}
                  onChange={(e) => setMemberIdInput(e.target.value)}
                  className="w-64"
                />
                <Button type="submit" size="sm">
                  {t("ce.orgGroups.addMemberButton", { defaultValue: "Add Member" })}
                </Button>
              </form>
            )}
            {members.users.length === 0 && members.identities.length === 0 ? (
              <div className="text-muted">
                {t("ce.orgGroups.noMembers", { defaultValue: "No members yet." })}
              </div>
            ) : (
              <div className="space-y-1">
                {[...members.users, ...members.identities].map((m) => (
                  <div key={m.id} className="flex items-center justify-between">
                    <span>
                      {m.name} ({m.memberType})
                    </span>
                    {canEditGroup && (
                      <IconButton
                        variant="ghost"
                        size="xs"
                        aria-label={t("ce.orgGroups.removeMemberAria", {
                          name: m.name,
                          defaultValue: "Remove {{name}}"
                        })}
                        onClick={async () => {
                          try {
                            await removeMember({
                              groupId: selectedGroupId,
                              memberType: m.memberType,
                              memberId: m.memberId
                            });
                          } catch (err) {
                            createNotification({
                              type: "error",
                              text: getCeErrorMessage(
                                err,
                                t("ce.orgGroups.removeMemberFailed", {
                                  defaultValue: "Failed to remove member."
                                })
                              )
                            });
                          }
                        }}
                      >
                        <Trash2Icon />
                      </IconButton>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
};

export const OrgCeRolesSection = () => {
  const { t } = useTranslation();
  const { user } = useUser();
  const { permission } = useOrgPermission();

  const canCreateOrgRole = permission.can(OrgPermissionActions.Create, OrgPermissionSubjects.Role);
  const canEditOrgRole = permission.can(OrgPermissionActions.Edit, OrgPermissionSubjects.Role);
  const canDeleteOrgRole = permission.can(OrgPermissionActions.Delete, OrgPermissionSubjects.Role);

  const { data: orgRoles = [] } = useListCeOrgRoles();
  const { mutateAsync: createOrgRole, isPending: isCreatingOrgRole } = useCreateCeOrgRole();
  const { mutateAsync: updateOrgRole } = useUpdateCeOrgRole();
  const { mutateAsync: deleteOrgRole } = useDeleteCeOrgRole();
  const { mutateAsync: assignOrgRole } = useAssignCeOrgRole();
  const { mutateAsync: unassignOrgRole } = useUnassignCeOrgRole();

  const [orgRoleName, setOrgRoleName] = useState("");
  const [orgRoleSlug, setOrgRoleSlug] = useState("");
  const [orgRoleSubject, setOrgRoleSubject] = useState("groups");
  const [orgRoleAction, setOrgRoleAction] = useState("read");
  const [orgRoleEffect, setOrgRoleEffect] = useState<"allow" | "deny">("allow");
  const [editingOrgRoleId, setEditingOrgRoleId] = useState<string | null>(null);
  const [editingOrgRoleName, setEditingOrgRoleName] = useState("");
  const [selectedOrgRoleId, setSelectedOrgRoleId] = useState("");
  const [assignActorType, setAssignActorType] = useState<"user" | "identity" | "group">("user");
  const [assignActorId, setAssignActorId] = useState("");
  const { data: orgRoleAssignments = [] } = useListCeOrgRoleAssignments(selectedOrgRoleId);

  const handleCreateOrgRole = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!orgRoleName.trim() || !orgRoleSlug.trim()) return;
    try {
      const created = await createOrgRole({
        name: orgRoleName.trim(),
        slug: orgRoleSlug.trim(),
        permissions: [
          {
            action: [orgRoleAction.trim() || "read"],
            subject: orgRoleSubject.trim() || "groups",
            inverted: orgRoleEffect === "deny"
          }
        ]
      });
      setOrgRoleName("");
      setOrgRoleSlug("");
      createNotification({
        type: "success",
        text: t("ce.orgRoles.roleCreated", {
          name: created.name,
          defaultValue: "Organization role '{{name}}' created."
        })
      });
    } catch (err) {
      createNotification({
        type: "error",
        text: getCeErrorMessage(
          err,
          t("ce.orgRoles.createRoleFailed", {
            defaultValue: "Failed to create organization role."
          })
        )
      });
    }
  };

  return (
    <>
      <Card className="mt-6" data-testid="ce-org-roles-section">
      <CardHeader>
        <CardTitle>
          {t("ce.orgRoles.title", { defaultValue: "CE Organization Custom Roles" })}
        </CardTitle>
        <CardDescription>
          {t("ce.orgRoles.description", {
            defaultValue: "Create and manage organization-level custom roles backed by CASL rules."
          })}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <form
          onSubmit={handleCreateOrgRole}
          className="grid max-w-4xl grid-cols-1 gap-3 sm:grid-cols-6"
        >
          <Field>
            <FieldLabel htmlFor="ce-org-role-name">
              {t("ce.orgRoles.roleNameLabel", { defaultValue: "Role Name" })}
            </FieldLabel>
            <Input
              id="ce-org-role-name"
              placeholder={t("ce.orgRoles.roleNamePlaceholder", {
                defaultValue: "Group Viewer"
              })}
              value={orgRoleName}
              onChange={(e) => setOrgRoleName(e.target.value)}
            />
          </Field>
          <Field>
            <FieldLabel htmlFor="ce-org-role-slug">
              {t("ce.orgRoles.roleSlugLabel", { defaultValue: "Role Slug" })}
            </FieldLabel>
            <Input
              id="ce-org-role-slug"
              placeholder={t("ce.orgRoles.roleSlugPlaceholder", {
                defaultValue: "group-viewer"
              })}
              value={orgRoleSlug}
              onChange={(e) => setOrgRoleSlug(e.target.value)}
            />
          </Field>
          <Field>
            <FieldLabel htmlFor="ce-org-role-subject">
              {t("ce.common.subject", { defaultValue: "Subject" })}
            </FieldLabel>
            <Input
              id="ce-org-role-subject"
              value={orgRoleSubject}
              onChange={(e) => setOrgRoleSubject(e.target.value)}
            />
          </Field>
          <Field>
            <FieldLabel htmlFor="ce-org-role-action">
              {t("ce.common.action", { defaultValue: "Action" })}
            </FieldLabel>
            <Input
              id="ce-org-role-action"
              value={orgRoleAction}
              onChange={(e) => setOrgRoleAction(e.target.value)}
            />
          </Field>
          <Field>
            <FieldLabel htmlFor="ce-org-role-effect">
              {t("ce.common.effect", { defaultValue: "Effect" })}
            </FieldLabel>
            <select
              id="ce-org-role-effect"
              className="h-9 w-full rounded-md border border-border bg-container px-2 text-sm text-foreground"
              value={orgRoleEffect}
              onChange={(e) => setOrgRoleEffect(e.target.value as "allow" | "deny")}
            >
              <option value="allow">{t("ce.common.allow", { defaultValue: "Allow" })}</option>
              <option value="deny">
                {t("ce.common.denyCannot", { defaultValue: "Deny (cannot)" })}
              </option>
            </select>
          </Field>
          <div className="flex items-end">
            <Button type="submit" isPending={isCreatingOrgRole} isDisabled={!canCreateOrgRole}>
              {t("ce.orgRoles.createRoleButton", { defaultValue: "Create Org Role" })}
            </Button>
          </div>
        </form>

        <div className="space-y-2" data-testid="ce-org-roles-list">
          {orgRoles.map((role) => (
            <div
              key={role.id}
              className="flex items-center justify-between gap-2 rounded-md border border-border px-3 py-2 text-sm"
            >
              <div className="flex items-center gap-2">
                {editingOrgRoleId === role.id ? (
                  <>
                    <Input
                      value={editingOrgRoleName}
                      onChange={(e) => setEditingOrgRoleName(e.target.value)}
                      className="h-8 w-44"
                    />
                    <Button
                      size="xs"
                      onClick={async () => {
                        if (!editingOrgRoleName.trim()) return;
                        try {
                          await updateOrgRole({ roleId: role.id, name: editingOrgRoleName.trim() });
                          setEditingOrgRoleId(null);
                          createNotification({
                            type: "success",
                            text: t("ce.orgRoles.roleUpdated", {
                              slug: role.slug,
                              defaultValue: "Updated organization role {{slug}}."
                            })
                          });
                        } catch (err) {
                          createNotification({
                            type: "error",
                            text: getCeErrorMessage(
                              err,
                              t("ce.orgRoles.updateRoleFailed", {
                                defaultValue: "Failed to update organization role."
                              })
                            )
                          });
                        }
                      }}
                    >
                      {t("ce.common.save", { defaultValue: "Save" })}
                    </Button>
                  </>
                ) : (
                  <>
                    <span className="font-medium">{role.name}</span>
                    <Badge variant="neutral">{role.slug}</Badge>
                  </>
                )}
              </div>
              <div className="flex items-center gap-1">
                <Button
                  variant="ghost"
                  size="xs"
                  onClick={() =>
                    setSelectedOrgRoleId(selectedOrgRoleId === role.id ? "" : role.id)
                  }
                >
                  {t("ce.common.assign", { defaultValue: "Assign" })}
                </Button>
                {canEditOrgRole && (
                  <Button
                    variant="ghost"
                    size="xs"
                    onClick={() => {
                      setEditingOrgRoleId(role.id);
                      setEditingOrgRoleName(role.name);
                    }}
                  >
                    {t("ce.common.rename", { defaultValue: "Rename" })}
                  </Button>
                )}
                {canDeleteOrgRole && (
                  <IconButton
                    variant="ghost"
                    size="xs"
                    aria-label={t("ce.orgRoles.deleteRoleAria", {
                      slug: role.slug,
                      defaultValue: "Delete org role {{slug}}"
                    })}
                    onClick={async () => {
                      try {
                        await deleteOrgRole({ roleId: role.id });
                        if (selectedOrgRoleId === role.id) setSelectedOrgRoleId("");
                        createNotification({
                          type: "success",
                          text: t("ce.orgRoles.roleDeleted", {
                            slug: role.slug,
                            defaultValue: "Deleted organization role {{slug}}."
                          })
                        });
                      } catch (err) {
                        createNotification({
                          type: "error",
                          text: getCeErrorMessage(
                            err,
                            t("ce.orgRoles.deleteRoleFailed", {
                              defaultValue: "Failed to delete organization role."
                            })
                          )
                        });
                      }
                    }}
                  >
                    <Trash2Icon />
                  </IconButton>
                )}
              </div>
            </div>
          ))}
        </div>

        {selectedOrgRoleId && (
          <div
            className="space-y-3 rounded-md border border-border p-3 text-sm"
            data-testid="ce-org-role-assignments"
          >
            <div className="font-medium">
              {t("ce.orgRoles.assignmentsTitle", { defaultValue: "Organization Role Assignments" })}
            </div>
            {canEditOrgRole && (
              <form
                className="flex flex-wrap items-end gap-2"
                onSubmit={async (e) => {
                  e.preventDefault();
                  const targetId =
                    assignActorId.trim() || (assignActorType === "user" ? user?.id : "");
                  if (!targetId) return;
                  try {
                    await assignOrgRole({
                      roleId: selectedOrgRoleId,
                      actorType: assignActorType,
                      actorId: targetId
                    });
                    setAssignActorId("");
                    createNotification({
                      type: "success",
                      text: t("ce.orgRoles.roleAssigned", {
                        defaultValue: "Organization role assigned."
                      })
                    });
                  } catch (err) {
                    createNotification({
                      type: "error",
                      text: getCeErrorMessage(
                        err,
                        t("ce.orgRoles.assignRoleFailed", {
                          defaultValue: "Failed to assign organization role."
                        })
                      )
                    });
                  }
                }}
              >
                <select
                  aria-label={t("ce.orgRoles.assignmentActorTypeAria", {
                    defaultValue: "Org role assignment actor type"
                  })}
                  className="h-9 rounded-md border border-border bg-container px-2 text-sm text-foreground"
                  value={assignActorType}
                  onChange={(e) =>
                    setAssignActorType(e.target.value as "user" | "identity" | "group")
                  }
                >
                  <option value="user">{t("ce.common.user", { defaultValue: "User" })}</option>
                  <option value="identity">
                    {t("ce.common.identity", { defaultValue: "Identity" })}
                  </option>
                  <option value="group">{t("ce.common.group", { defaultValue: "Group" })}</option>
                </select>
                <Input
                  placeholder={t("ce.common.actorUuidPlaceholder", {
                    defaultValue: "Actor UUID (blank = current user)"
                  })}
                  value={assignActorId}
                  onChange={(e) => setAssignActorId(e.target.value)}
                  className="w-64"
                />
                <Button type="submit" size="sm">
                  {t("ce.orgRoles.assignRoleButton", { defaultValue: "Assign Org Role" })}
                </Button>
              </form>
            )}
            {orgRoleAssignments.length === 0 ? (
              <div className="text-muted">
                {t("ce.common.noAssignments", { defaultValue: "No assignments yet." })}
              </div>
            ) : (
              <div className="space-y-1">
                {orgRoleAssignments.map((a) => (
                  <div key={a.id} className="flex items-center justify-between">
                    <span>
                      {a.actorType}: {a.actorId}
                    </span>
                    {canEditOrgRole && (
                      <Button
                        variant="ghost"
                        size="xs"
                        onClick={async () => {
                          try {
                            await unassignOrgRole({
                              roleId: selectedOrgRoleId,
                              actorType: a.actorType,
                              actorId: a.actorId
                            });
                            createNotification({
                              type: "success",
                              text: t("ce.orgRoles.roleUnassigned", {
                                defaultValue: "Organization role unassigned."
                              })
                            });
                          } catch (err) {
                            createNotification({
                              type: "error",
                              text: getCeErrorMessage(
                                err,
                                t("ce.orgRoles.unassignRoleFailed", {
                                  defaultValue: "Failed to unassign organization role."
                                })
                              )
                            });
                          }
                        }}
                      >
                        {t("ce.common.unassign", { defaultValue: "Unassign" })}
                      </Button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
    <OrgCeAdditionalPrivilegesCard />
    </>
  );
};

export const OrgCeAdditionalPrivilegesCard = () => {
  const { t } = useTranslation();
  const { user } = useUser();
  const { data: privileges = [] } = useCeOrgAdditionalPrivileges();
  const createPriv = useCreateCeOrgAdditionalPrivilege();
  const deletePriv = useDeleteCeOrgAdditionalPrivilege();

  const [slug, setSlug] = useState("");
  const [actorType, setActorType] = useState<"user" | "identity">("user");
  const [actorId, setActorId] = useState("");
  const [temporaryRange, setTemporaryRange] = useState("2h");

  return (
    <Card className="mt-6" data-testid="ce-org-additional-privileges-section">
      <CardHeader>
        <CardTitle>
          {t("ce.orgPrivileges.title", { defaultValue: "CE Organization Additional Privileges" })}
        </CardTitle>
        <CardDescription>
          {t("ce.orgPrivileges.description", {
            defaultValue:
              "Grant time-bounded or permanent additional organization privileges to users or machine identities."
          })}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <form
          className="flex flex-wrap items-end gap-2"
          onSubmit={async (e) => {
            e.preventDefault();
            const targetId = actorId.trim() || (actorType === "user" ? user?.id : "");
            if (!slug.trim() || !targetId) return;
            await createPriv.mutateAsync({
              slug: slug.trim(),
              actorType,
              actorId: targetId,
              permissions: [{ action: "read", subject: "member" }],
              isTemporary: Boolean(temporaryRange.trim()),
              temporaryRange: temporaryRange.trim() || null
            });
            setSlug("");
            setActorId("");
            createNotification({
              type: "success",
              text: t("ce.orgPrivileges.created", {
                defaultValue: "Organization additional privilege granted."
              })
            });
          }}
        >
          <Input
            placeholder={t("ce.orgPrivileges.slugPlaceholder", {
              defaultValue: "Privilege slug (e.g. temp-member-audit)"
            })}
            value={slug}
            onChange={(e) => setSlug(e.target.value)}
            className="w-56"
          />
          <select
            className="h-9 rounded-md border border-border bg-container px-2 text-sm text-foreground"
            value={actorType}
            onChange={(e) => setActorType(e.target.value as "user" | "identity")}
          >
            <option value="user">{t("ce.common.user", { defaultValue: "User" })}</option>
            <option value="identity">{t("ce.common.identity", { defaultValue: "Identity" })}</option>
          </select>
          <Input
            placeholder={t("ce.common.actorUuidPlaceholder", {
              defaultValue: "Actor UUID (blank = current user)"
            })}
            value={actorId}
            onChange={(e) => setActorId(e.target.value)}
            className="w-56"
          />
          <Input
            placeholder="TTL (e.g. 2h)"
            value={temporaryRange}
            onChange={(e) => setTemporaryRange(e.target.value)}
            className="w-28"
          />
          <Button type="submit" size="sm" isPending={createPriv.isPending}>
            {t("ce.orgPrivileges.grantButton", { defaultValue: "Grant Privilege" })}
          </Button>
        </form>

        <div className="space-y-1.5 text-xs">
          {privileges.length === 0 ? (
            <div className="text-muted">
              {t("ce.orgPrivileges.empty", { defaultValue: "No additional organization privileges." })}
            </div>
          ) : (
            privileges.map((p) => (
              <div
                key={p.id}
                className="flex items-center justify-between rounded border border-border px-3 py-1.5"
              >
                <span>
                  <span className="font-mono font-medium">{p.slug}</span> ({p.actorType}: {p.actorId}
                  )
                  {p.isTemporary && p.temporaryAccessEndTime && (
                    <Badge variant="info" className="ml-2">
                      until {new Date(p.temporaryAccessEndTime).toLocaleString()}
                    </Badge>
                  )}
                </span>
                <Button
                  type="button"
                  size="xs"
                  variant="danger"
                  onClick={() => deletePriv.mutate(p.id)}
                >
                  {t("ce.common.delete", { defaultValue: "Delete" })}
                </Button>
              </div>
            ))
          )}
        </div>
      </CardContent>
    </Card>
  );
};
