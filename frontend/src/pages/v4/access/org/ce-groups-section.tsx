import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Badge } from "@infisical/cipher/ui/badge";
import { Button } from "@infisical/cipher/ui/button";
import { Field } from "@infisical/cipher/ui/field";
import { Input } from "@infisical/cipher/ui/input";
import { Stack } from "@infisical/cipher/ui/layout";
import { SettingsCard } from "@infisical/cipher/ui/settings-card";

import {
  OrgPermissionActions,
  OrgPermissionGroupActions,
  OrgPermissionSubjects
} from "@app/context/OrgPermissionContext/types";

import { useV4Adapter } from "../../data/adapters";
import { useV4Session } from "../../data/session/contract";
import { useOrgPermission } from "../permissions";
import { failed, saved } from "../toast";

export const CeOrgGroupsSection = () => {
  const { t } = useTranslation();
  const session = useV4Session();
  const access = useV4Adapter("access");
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

  const { data: groups = [] } = access.useCeGroups();
  const createGroup = access.useCreateCeGroup();
  const updateGroup = access.useUpdateCeGroup();
  const deleteGroup = access.useDeleteCeGroup();
  const addMember = access.useAddCeGroupMember();
  const removeMember = access.useRemoveCeGroupMember();

  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [editingGroupId, setEditingGroupId] = useState<string | null>(null);
  const [editingGroupName, setEditingGroupName] = useState("");
  const [selectedGroupId, setSelectedGroupId] = useState("");
  const [memberType, setMemberType] = useState<"user" | "identity">("user");
  const [memberId, setMemberId] = useState("");
  const { data: members } = access.useCeGroupMembers(selectedGroupId);

  return (
    <SettingsCard
      title={t("ce.orgGroups.title", { defaultValue: "CE Organization Groups" })}
      description={t("ce.orgGroups.v4Description", {
        defaultValue: "Create organization groups and manage user or machine identity memberships."
      })}
    >
      <Stack gap={12}>
        <Field label={t("ce.orgGroups.v4GroupNameLabel", { defaultValue: "Group name" })}>
          <Input value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label={t("ce.orgGroups.v4GroupSlugLabel", { defaultValue: "Group slug" })}>
          <Input value={slug} onChange={(e) => setSlug(e.target.value)} />
        </Field>
        <Button
          disabled={!canCreateGroup}
          onClick={async () => {
            if (!name.trim() || !slug.trim()) return;
            try {
              const created = await createGroup.mutateAsync({ name: name.trim(), slug: slug.trim() });
              setName("");
              setSlug("");
              setSelectedGroupId(created.id);
              saved(t("ce.orgGroups.v4GroupCreated", { defaultValue: "Group created" }));
            } catch (err) {
              failed(
                t("ce.orgGroups.v4CreateGroupFailed", { defaultValue: "Failed to create group" }),
                err
              );
            }
          }}
        >
          {t("ce.orgGroups.v4CreateGroupButton", { defaultValue: "Create group" })}
        </Button>
        {groups.map((group) => (
          <div key={group.id} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
            {editingGroupId === group.id ? (
              <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                <Input
                  value={editingGroupName}
                  onChange={(e) => setEditingGroupName(e.target.value)}
                />
                <Button
                  size="sm"
                  onClick={async () => {
                    if (!editingGroupName.trim()) return;
                    try {
                      await updateGroup.mutateAsync({
                        groupId: group.id,
                        name: editingGroupName.trim()
                      });
                      setEditingGroupId(null);
                      saved(
                        t("ce.orgGroups.v4GroupUpdated", {
                          slug: group.slug,
                          defaultValue: "Updated group {{slug}}"
                        })
                      );
                    } catch (err) {
                      failed(
                        t("ce.orgGroups.v4UpdateGroupFailed", {
                          defaultValue: "Failed to update group"
                        }),
                        err
                      );
                    }
                  }}
                >
                  {t("ce.common.save", { defaultValue: "Save" })}
                </Button>
              </div>
            ) : (
              <button type="button" onClick={() => setSelectedGroupId(group.id)}>
                {group.name} <Badge tone="outline">{group.slug}</Badge>
              </button>
            )}
            <div style={{ display: "flex", gap: 8 }}>
              {canEditGroup && (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    setEditingGroupId(group.id);
                    setEditingGroupName(group.name);
                  }}
                >
                  {t("ce.common.rename", { defaultValue: "Rename" })}
                </Button>
              )}
              {canEditGroup && (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={async () => {
                    try {
                      await addMember.mutateAsync({
                        groupId: group.id,
                        memberType: "user",
                        memberId: session.user.id
                      });
                      setSelectedGroupId(group.id);
                      saved(
                        t("ce.orgGroups.v4AddedCurrentUser", {
                          slug: group.slug,
                          defaultValue: "Added current user to {{slug}}"
                        })
                      );
                    } catch (err) {
                      failed(
                        t("ce.orgGroups.v4AddMemberFailed", {
                          defaultValue: "Failed to add member"
                        }),
                        err
                      );
                    }
                  }}
                >
                  {t("ce.orgGroups.addMeButton", { defaultValue: "Add me" })}
                </Button>
              )}
              {canDeleteGroup && (
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={async () => {
                    try {
                      await deleteGroup.mutateAsync({ groupId: group.id });
                      if (selectedGroupId === group.id) setSelectedGroupId("");
                      saved(
                        t("ce.orgGroups.v4GroupDeleted", {
                          slug: group.slug,
                          defaultValue: "Deleted group {{slug}}"
                        })
                      );
                    } catch (err) {
                      failed(
                        t("ce.orgGroups.v4DeleteGroupFailed", {
                          defaultValue: "Failed to delete group"
                        }),
                        err
                      );
                    }
                  }}
                >
                  {t("ce.common.delete", { defaultValue: "Delete" })}
                </Button>
              )}
            </div>
          </div>
        ))}
        {selectedGroupId && members && (
          <Stack gap={8}>
            {canEditGroup && (
              <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                <select
                  value={memberType}
                  onChange={(e) => setMemberType(e.target.value as "user" | "identity")}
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
                  value={memberId}
                  onChange={(e) => setMemberId(e.target.value)}
                />
                <Button
                  size="sm"
                  onClick={async () => {
                    if (!memberId.trim()) return;
                    try {
                      await addMember.mutateAsync({
                        groupId: selectedGroupId,
                        memberType,
                        memberId: memberId.trim()
                      });
                      setMemberId("");
                      saved(t("ce.orgGroups.v4MemberAdded", { defaultValue: "Member added" }));
                    } catch (err) {
                      failed(
                        t("ce.orgGroups.v4AddMemberFailed", {
                          defaultValue: "Failed to add member"
                        }),
                        err
                      );
                    }
                  }}
                >
                  {t("ce.orgGroups.v4AddMemberButton", { defaultValue: "Add member" })}
                </Button>
              </div>
            )}
            {[...members.users, ...members.identities].map((m) => (
              <div
                key={m.id}
                style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}
              >
                <span>
                  {m.name} ({m.memberType})
                </span>
                {canEditGroup && (
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={async () => {
                      try {
                        await removeMember.mutateAsync({
                          groupId: selectedGroupId,
                          memberType: m.memberType,
                          memberId: m.memberId
                        });
                        saved(t("ce.orgGroups.v4MemberRemoved", { defaultValue: "Member removed" }));
                      } catch (err) {
                        failed(
                          t("ce.orgGroups.v4RemoveMemberFailed", {
                            defaultValue: "Failed to remove member"
                          }),
                          err
                        );
                      }
                    }}
                  >
                    {t("ce.common.remove", { defaultValue: "Remove" })}
                  </Button>
                )}
              </div>
            ))}
          </Stack>
        )}
      </Stack>
    </SettingsCard>
  );
};

export const CeOrgRolesSection = () => {
  const { t } = useTranslation();
  const session = useV4Session();
  const access = useV4Adapter("access");
  const { permission } = useOrgPermission();

  const canCreateOrgRole = permission.can(OrgPermissionActions.Create, OrgPermissionSubjects.Role);
  const canEditOrgRole = permission.can(OrgPermissionActions.Edit, OrgPermissionSubjects.Role);
  const canDeleteOrgRole = permission.can(OrgPermissionActions.Delete, OrgPermissionSubjects.Role);

  const { data: orgRoles = [] } = access.useCeOrgRoles();
  const createOrgRole = access.useCreateCeOrgRole();
  const updateOrgRole = access.useUpdateCeOrgRole();
  const deleteOrgRole = access.useDeleteCeOrgRole();
  const assignOrgRole = access.useAssignCeOrgRole();
  const unassignOrgRole = access.useUnassignCeOrgRole();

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
  const { data: orgRoleAssignments = [] } = access.useCeOrgRoleAssignments(selectedOrgRoleId);

  return (
    <SettingsCard
      title={t("ce.orgRoles.title", { defaultValue: "CE Organization Custom Roles" })}
      description={t("ce.orgRoles.description", {
        defaultValue: "Create and manage organization-level custom roles backed by CASL rules."
      })}
    >
      <Stack gap={12}>
        <Field label={t("ce.orgRoles.v4RoleNameLabel", { defaultValue: "Role name" })}>
          <Input value={orgRoleName} onChange={(e) => setOrgRoleName(e.target.value)} />
        </Field>
        <Field label={t("ce.orgRoles.v4RoleSlugLabel", { defaultValue: "Role slug" })}>
          <Input value={orgRoleSlug} onChange={(e) => setOrgRoleSlug(e.target.value)} />
        </Field>
        <Field label={t("ce.common.subject", { defaultValue: "Subject" })}>
          <Input value={orgRoleSubject} onChange={(e) => setOrgRoleSubject(e.target.value)} />
        </Field>
        <Field label={t("ce.common.action", { defaultValue: "Action" })}>
          <Input value={orgRoleAction} onChange={(e) => setOrgRoleAction(e.target.value)} />
        </Field>
        <Field label={t("ce.orgRoles.v4RuleEffectLabel", { defaultValue: "Rule effect" })}>
          <select
            value={orgRoleEffect}
            onChange={(e) => setOrgRoleEffect(e.target.value as "allow" | "deny")}
          >
            <option value="allow">{t("ce.common.allow", { defaultValue: "Allow" })}</option>
            <option value="deny">
              {t("ce.common.denyCannot", { defaultValue: "Deny (cannot)" })}
            </option>
          </select>
        </Field>
        <Button
          disabled={!canCreateOrgRole}
          onClick={async () => {
            if (!orgRoleName.trim() || !orgRoleSlug.trim()) return;
            try {
              await createOrgRole.mutateAsync({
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
              saved(t("ce.orgRoles.v4RoleCreated", { defaultValue: "Organization role created" }));
            } catch (err) {
              failed(
                t("ce.orgRoles.v4CreateRoleFailed", {
                  defaultValue: "Failed to create organization role"
                }),
                err
              );
            }
          }}
        >
          {t("ce.orgRoles.v4CreateRoleButton", { defaultValue: "Create org role" })}
        </Button>
        {orgRoles.map((role) => (
          <div key={role.id} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
            {editingOrgRoleId === role.id ? (
              <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                <Input
                  value={editingOrgRoleName}
                  onChange={(e) => setEditingOrgRoleName(e.target.value)}
                />
                <Button
                  size="sm"
                  onClick={async () => {
                    if (!editingOrgRoleName.trim()) return;
                    try {
                      await updateOrgRole.mutateAsync({
                        roleId: role.id,
                        name: editingOrgRoleName.trim()
                      });
                      setEditingOrgRoleId(null);
                      saved(
                        t("ce.orgRoles.v4RoleUpdated", {
                          slug: role.slug,
                          defaultValue: "Updated organization role {{slug}}"
                        })
                      );
                    } catch (err) {
                      failed(
                        t("ce.orgRoles.v4UpdateRoleFailed", {
                          defaultValue: "Failed to update organization role"
                        }),
                        err
                      );
                    }
                  }}
                >
                  {t("ce.common.save", { defaultValue: "Save" })}
                </Button>
              </div>
            ) : (
              <span>
                {role.name} <Badge tone="outline">{role.slug}</Badge>
              </span>
            )}
            <div style={{ display: "flex", gap: 8 }}>
              <Button
                variant="outline"
                size="sm"
                onClick={() =>
                  setSelectedOrgRoleId(selectedOrgRoleId === role.id ? "" : role.id)
                }
              >
                {t("ce.common.assign", { defaultValue: "Assign" })}
              </Button>
              {canEditOrgRole && (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    setEditingOrgRoleId(role.id);
                    setEditingOrgRoleName(role.name);
                  }}
                >
                  {t("ce.common.rename", { defaultValue: "Rename" })}
                </Button>
              )}
              {canDeleteOrgRole && (
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={async () => {
                    try {
                      await deleteOrgRole.mutateAsync({ roleId: role.id });
                      if (selectedOrgRoleId === role.id) setSelectedOrgRoleId("");
                      saved(
                        t("ce.orgRoles.v4RoleDeleted", {
                          slug: role.slug,
                          defaultValue: "Deleted organization role {{slug}}"
                        })
                      );
                    } catch (err) {
                      failed(
                        t("ce.orgRoles.v4DeleteRoleFailed", {
                          defaultValue: "Failed to delete organization role"
                        }),
                        err
                      );
                    }
                  }}
                >
                  {t("ce.common.delete", { defaultValue: "Delete" })}
                </Button>
              )}
            </div>
          </div>
        ))}
        {selectedOrgRoleId && (
          <Stack gap={8}>
            {canEditOrgRole && (
              <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                <select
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
                />
                <Button
                  size="sm"
                  onClick={async () => {
                    const targetId =
                      assignActorId.trim() || (assignActorType === "user" ? session.user.id : "");
                    if (!targetId) return;
                    try {
                      await assignOrgRole.mutateAsync({
                        roleId: selectedOrgRoleId,
                        actorType: assignActorType,
                        actorId: targetId
                      });
                      setAssignActorId("");
                      saved(
                        t("ce.orgRoles.v4RoleAssigned", {
                          defaultValue: "Organization role assigned"
                        })
                      );
                    } catch (err) {
                      failed(
                        t("ce.orgRoles.v4AssignRoleFailed", {
                          defaultValue: "Failed to assign organization role"
                        }),
                        err
                      );
                    }
                  }}
                >
                  {t("ce.orgRoles.v4AssignRoleButton", { defaultValue: "Assign org role" })}
                </Button>
              </div>
            )}
            {orgRoleAssignments.map((a) => (
              <div
                key={a.id}
                style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}
              >
                <span>
                  {a.actorType}: {a.actorId}
                </span>
                {canEditOrgRole && (
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={async () => {
                      try {
                        await unassignOrgRole.mutateAsync({
                          roleId: selectedOrgRoleId,
                          actorType: a.actorType,
                          actorId: a.actorId
                        });
                        saved(
                          t("ce.orgRoles.v4RoleUnassigned", {
                            defaultValue: "Organization role unassigned"
                          })
                        );
                      } catch (err) {
                        failed(
                          t("ce.orgRoles.v4UnassignRoleFailed", {
                            defaultValue: "Failed to unassign organization role"
                          }),
                          err
                        );
                      }
                    }}
                  >
                    {t("ce.common.unassign", { defaultValue: "Unassign" })}
                  </Button>
                )}
              </div>
            ))}
          </Stack>
        )}
      </Stack>
    </SettingsCard>
  );
};
