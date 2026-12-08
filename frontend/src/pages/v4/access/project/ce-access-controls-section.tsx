import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Badge } from "@infisical/cipher/ui/badge";
import { Button } from "@infisical/cipher/ui/button";
import { Field } from "@infisical/cipher/ui/field";
import { Input } from "@infisical/cipher/ui/input";
import { Stack } from "@infisical/cipher/ui/layout";
import { SettingsCard } from "@infisical/cipher/ui/settings-card";

import {
  ProjectPermissionActions,
  ProjectPermissionIdentityActions,
  ProjectPermissionMemberActions,
  ProjectPermissionSub
} from "@app/context/ProjectPermissionContext/types";
import type { TCeEvaluateResult } from "@app/hooks/api/accessControlCe";

import { useV4Adapter } from "../../data/adapters";
import { useV4Session } from "../../data/session/contract";
import { useProjectPermission } from "../permissions";
import { failed, saved } from "../toast";
import { useProjectScope } from "./scope";

export const CeProjectAccessControlsSection = () => {
  const { t } = useTranslation();
  const { projectId } = useProjectScope();
  const session = useV4Session();
  const access = useV4Adapter("access");
  const { permission } = useProjectPermission(projectId);

  const canCreateRole = permission.can(ProjectPermissionActions.Create, ProjectPermissionSub.Role);
  const canEditRole = permission.can(ProjectPermissionActions.Edit, ProjectPermissionSub.Role);
  const canDeleteRole = permission.can(ProjectPermissionActions.Delete, ProjectPermissionSub.Role);
  const canEditPrivileges =
    permission.can(ProjectPermissionMemberActions.Edit, ProjectPermissionSub.Member) ||
    permission.can(ProjectPermissionIdentityActions.Edit, ProjectPermissionSub.Identity);

  const { data: roles = [] } = access.useCeProjectRoles(projectId);
  const createRole = access.useCreateCeProjectRole();
  const updateRole = access.useUpdateCeProjectRole();
  const deleteRole = access.useDeleteCeProjectRole();
  const assignRole = access.useAssignCeProjectRole();
  const unassignRole = access.useUnassignCeProjectRole();

  const { data: privileges = [] } = access.useCeProjectPrivileges(projectId);
  const createPrivilege = access.useCreateCeProjectPrivilege();
  const updatePrivilege = access.useUpdateCeProjectPrivilege();
  const deletePrivilege = access.useDeleteCeProjectPrivilege();

  const evaluatePermission = access.useEvaluateCeProjectPermission();

  const [roleName, setRoleName] = useState("");
  const [roleSlug, setRoleSlug] = useState("");
  const [roleEnv, setRoleEnv] = useState("dev");
  const [roleEffect, setRoleEffect] = useState<"allow" | "deny">("allow");
  const [editingRoleId, setEditingRoleId] = useState<string | null>(null);
  const [editingRoleName, setEditingRoleName] = useState("");
  const [selectedRoleId, setSelectedRoleId] = useState("");
  const [assignActorType, setAssignActorType] = useState<"user" | "identity" | "group">("user");
  const [assignActorId, setAssignActorId] = useState("");
  const { data: roleAssignments = [] } = access.useCeProjectRoleAssignments(
    projectId,
    selectedRoleId
  );

  const [privName, setPrivName] = useState("");
  const [privRange, setPrivRange] = useState("1h");
  const [privActorType, setPrivActorType] = useState<"user" | "identity">("user");
  const [privActorId, setPrivActorId] = useState("");
  const [editingPrivId, setEditingPrivId] = useState<string | null>(null);
  const [editingPrivName, setEditingPrivName] = useState("");

  const [evalAction, setEvalAction] = useState("readValue");
  const [evalSubject, setEvalSubject] = useState("secrets");
  const [evalEnv, setEvalEnv] = useState("dev");
  const [evalResult, setEvalResult] = useState<TCeEvaluateResult | null>(null);

  return (
    <Stack gap={24} data-testid="ce-access-controls-section">
      <SettingsCard
        title={t("ce.projectAccess.rolesTitle", { defaultValue: "CE Custom Roles" })}
        description={t("ce.projectAccess.v4RolesDescription", {
          defaultValue: "Create fine-grained project roles backed by CASL rules."
        })}
      >
        <Stack gap={12}>
          <Field label={t("ce.projectAccess.v4RoleNameLabel", { defaultValue: "Role name" })}>
            <Input value={roleName} onChange={(e) => setRoleName(e.target.value)} />
          </Field>
          <Field label={t("ce.projectAccess.v4RoleSlugLabel", { defaultValue: "Role slug" })}>
            <Input value={roleSlug} onChange={(e) => setRoleSlug(e.target.value)} />
          </Field>
          <Field label={t("ce.projectAccess.environmentLabel", { defaultValue: "Environment" })}>
            <Input value={roleEnv} onChange={(e) => setRoleEnv(e.target.value)} />
          </Field>
          <Field
            label={t("ce.projectAccess.v4RuleEffectLabel", {
              defaultValue: "Rule effect (allow or deny)"
            })}
          >
            <select
              value={roleEffect}
              onChange={(e) => setRoleEffect(e.target.value as "allow" | "deny")}
            >
              <option value="allow">{t("ce.common.allow", { defaultValue: "Allow" })}</option>
              <option value="deny">
                {t("ce.common.denyCannot", { defaultValue: "Deny (cannot)" })}
              </option>
            </select>
          </Field>
          <Button
            disabled={!canCreateRole}
            onClick={async () => {
              if (!roleName.trim() || !roleSlug.trim()) return;
              try {
                await createRole.mutateAsync({
                  projectId,
                  name: roleName.trim(),
                  slug: roleSlug.trim(),
                  permissions: [
                    {
                      action: ["readValue", "describeSecret"],
                      subject: "secrets",
                      conditions: { environment: roleEnv.trim() || "dev" },
                      inverted: roleEffect === "deny"
                    }
                  ]
                });
                setRoleName("");
                setRoleSlug("");
                saved(t("ce.projectAccess.v4RoleCreated", { defaultValue: "Custom role created" }));
              } catch (err) {
                failed(
                  t("ce.projectAccess.v4CreateRoleFailed", {
                    defaultValue: "Failed to create custom role"
                  }),
                  err
                );
              }
            }}
          >
            {t("ce.projectAccess.v4CreateRoleButton", { defaultValue: "Create role" })}
          </Button>
          {roles.map((role) => (
            <div key={role.id} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
              {editingRoleId === role.id ? (
                <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                  <Input
                    value={editingRoleName}
                    onChange={(e) => setEditingRoleName(e.target.value)}
                  />
                  <Button
                    size="sm"
                    onClick={async () => {
                      if (!editingRoleName.trim()) return;
                      try {
                        await updateRole.mutateAsync({
                          projectId,
                          roleId: role.id,
                          name: editingRoleName.trim()
                        });
                        setEditingRoleId(null);
                        saved(
                          t("ce.projectAccess.v4RoleUpdated", {
                            slug: role.slug,
                            defaultValue: "Updated role {{slug}}"
                          })
                        );
                      } catch (err) {
                        failed(
                          t("ce.projectAccess.v4UpdateRoleFailed", {
                            defaultValue: "Failed to update role"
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
                  onClick={() => setSelectedRoleId(selectedRoleId === role.id ? "" : role.id)}
                >
                  {t("ce.common.assign", { defaultValue: "Assign" })}
                </Button>
                {canEditRole && (
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      setEditingRoleId(role.id);
                      setEditingRoleName(role.name);
                    }}
                  >
                    {t("ce.common.rename", { defaultValue: "Rename" })}
                  </Button>
                )}
                {canDeleteRole && (
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={async () => {
                      try {
                        await deleteRole.mutateAsync({ projectId, roleId: role.id });
                        if (selectedRoleId === role.id) setSelectedRoleId("");
                        saved(
                          t("ce.projectAccess.v4RoleDeleted", {
                            slug: role.slug,
                            defaultValue: "Deleted role {{slug}}"
                          })
                        );
                      } catch (err) {
                        failed(
                          t("ce.projectAccess.v4DeleteRoleFailed", {
                            defaultValue: "Failed to delete role"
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
          {selectedRoleId && (
            <Stack gap={8}>
              {canEditPrivileges && (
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
                        await assignRole.mutateAsync({
                          projectId,
                          roleId: selectedRoleId,
                          actorType: assignActorType,
                          actorId: targetId
                        });
                        setAssignActorId("");
                        saved(t("ce.projectAccess.v4RoleAssigned", { defaultValue: "Role assigned" }));
                      } catch (err) {
                        failed(
                          t("ce.projectAccess.v4AssignRoleFailed", {
                            defaultValue: "Failed to assign role"
                          }),
                          err
                        );
                      }
                    }}
                  >
                    {t("ce.projectAccess.v4AssignRoleButton", { defaultValue: "Assign role" })}
                  </Button>
                </div>
              )}
              {roleAssignments.map((a) => (
                <div
                  key={a.id}
                  style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}
                >
                  <span>
                    {a.actorType}: {a.actorId}
                  </span>
                  {canEditPrivileges && (
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={async () => {
                        try {
                          await unassignRole.mutateAsync({
                            projectId,
                            roleId: selectedRoleId,
                            actorType: a.actorType,
                            actorId: a.actorId
                          });
                          saved(
                            t("ce.projectAccess.v4RoleUnassigned", {
                              defaultValue: "Role unassigned"
                            })
                          );
                        } catch (err) {
                          failed(
                            t("ce.projectAccess.v4UnassignRoleFailed", {
                              defaultValue: "Failed to unassign role"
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

      <SettingsCard
        title={t("ce.projectAccess.privilegesTitle", {
          defaultValue: "CE Additional Privileges"
        })}
        description={t("ce.projectAccess.v4PrivilegesDescription", {
          defaultValue: "Grant permanent or temporary permissions to project members."
        })}
      >
        <Stack gap={12}>
          <Field
            label={t("ce.projectAccess.v4PrivilegeNameLabel", { defaultValue: "Privilege name" })}
          >
            <Input value={privName} onChange={(e) => setPrivName(e.target.value)} />
          </Field>
          <Field
            label={t("ce.projectAccess.v4DurationLabel", {
              defaultValue: "Duration (e.g. 1h, blank = permanent)"
            })}
          >
            <Input value={privRange} onChange={(e) => setPrivRange(e.target.value)} />
          </Field>
          <Field label={t("ce.projectAccess.v4ActorTypeLabel", { defaultValue: "Actor type" })}>
            <select
              value={privActorType}
              onChange={(e) => setPrivActorType(e.target.value as "user" | "identity")}
            >
              <option value="user">{t("ce.common.user", { defaultValue: "User" })}</option>
              <option value="identity">
                {t("ce.common.identity", { defaultValue: "Identity" })}
              </option>
            </select>
          </Field>
          <Field
            label={t("ce.projectAccess.v4ActorIdOptionalLabel", {
              defaultValue: "Actor UUID (optional, defaults to current user)"
            })}
          >
            <Input value={privActorId} onChange={(e) => setPrivActorId(e.target.value)} />
          </Field>
          <Button
            disabled={!canEditPrivileges}
            onClick={async () => {
              const targetActorId = privActorId.trim() || session.user.id;
              if (!privName.trim() || !targetActorId) return;
              try {
                await createPrivilege.mutateAsync({
                  projectId,
                  actorType: privActorType,
                  actorId: targetActorId,
                  name: privName.trim(),
                  isTemporary: Boolean(privRange.trim()),
                  temporaryRange: privRange.trim() || null,
                  temporaryAccessStartTime: privRange.trim() ? new Date().toISOString() : null,
                  permissions: [{ action: ["readValue", "describeSecret"], subject: "secrets" }]
                });
                setPrivName("");
                saved(
                  t("ce.projectAccess.v4PrivilegeGranted", {
                    defaultValue: "Additional privilege granted"
                  })
                );
              } catch (err) {
                failed(
                  t("ce.projectAccess.v4GrantPrivilegeFailed", {
                    defaultValue: "Failed to grant additional privilege"
                  }),
                  err
                );
              }
            }}
          >
            {t("ce.projectAccess.v4GrantPrivilegeButton", { defaultValue: "Grant privilege" })}
          </Button>
          {privileges.map((priv) => (
            <div key={priv.id} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
              {editingPrivId === priv.id ? (
                <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                  <Input
                    value={editingPrivName}
                    onChange={(e) => setEditingPrivName(e.target.value)}
                  />
                  <Button
                    size="sm"
                    onClick={async () => {
                      if (!editingPrivName.trim()) return;
                      try {
                        await updatePrivilege.mutateAsync({
                          projectId,
                          privilegeId: priv.id,
                          name: editingPrivName.trim()
                        });
                        setEditingPrivId(null);
                        saved(
                          t("ce.projectAccess.v4PrivilegeUpdated", {
                            name: editingPrivName.trim(),
                            defaultValue: "Updated privilege {{name}}"
                          })
                        );
                      } catch (err) {
                        failed(
                          t("ce.projectAccess.v4UpdatePrivilegeFailed", {
                            defaultValue: "Failed to update privilege"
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
                  {priv.name}{" "}
                  <Badge tone={priv.isTemporary ? "info" : "outline"}>
                    {priv.isTemporary
                      ? t("ce.projectAccess.temporaryBadge", {
                          range: priv.temporaryRange ?? "",
                          defaultValue: "Temporary ({{range}})"
                        })
                      : t("ce.projectAccess.permanentBadge", { defaultValue: "Permanent" })}
                  </Badge>
                </span>
              )}
              {canEditPrivileges && (
                <div style={{ display: "flex", gap: 8 }}>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      setEditingPrivId(priv.id);
                      setEditingPrivName(priv.name);
                    }}
                  >
                    {t("ce.common.rename", { defaultValue: "Rename" })}
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={async () => {
                      try {
                        await deletePrivilege.mutateAsync({ projectId, privilegeId: priv.id });
                        saved(
                          t("ce.projectAccess.v4PrivilegeDeleted", {
                            name: priv.name,
                            defaultValue: "Deleted privilege {{name}}"
                          })
                        );
                      } catch (err) {
                        failed(
                          t("ce.projectAccess.v4DeletePrivilegeFailed", {
                            defaultValue: "Failed to delete privilege"
                          }),
                          err
                        );
                      }
                    }}
                  >
                    {t("ce.common.delete", { defaultValue: "Delete" })}
                  </Button>
                </div>
              )}
            </div>
          ))}
        </Stack>
      </SettingsCard>

      <SettingsCard
        title={t("ce.projectAccess.evaluatorTitle", { defaultValue: "CE Permission Evaluator" })}
        description={t("ce.projectAccess.v4EvaluatorDescription", {
          defaultValue: "Evaluate an action on a subject in this project."
        })}
      >
        <Stack gap={12}>
          <Field label={t("ce.common.action", { defaultValue: "Action" })}>
            <Input value={evalAction} onChange={(e) => setEvalAction(e.target.value)} />
          </Field>
          <Field label={t("ce.common.subject", { defaultValue: "Subject" })}>
            <Input value={evalSubject} onChange={(e) => setEvalSubject(e.target.value)} />
          </Field>
          <Field label={t("ce.projectAccess.environmentLabel", { defaultValue: "Environment" })}>
            <Input value={evalEnv} onChange={(e) => setEvalEnv(e.target.value)} />
          </Field>
          <Button
            onClick={async () => {
              try {
                const res = await evaluatePermission.mutateAsync({
                  projectId,
                  action: evalAction.trim(),
                  subject: evalSubject.trim(),
                  fields: evalEnv.trim() ? { environment: evalEnv.trim() } : undefined
                });
                setEvalResult(res);
              } catch (err) {
                failed(
                  t("ce.projectAccess.v4EvaluateFailed", {
                    defaultValue: "Failed to evaluate permission"
                  }),
                  err
                );
              }
            }}
          >
            {t("ce.projectAccess.evaluateButton", { defaultValue: "Evaluate" })}
          </Button>
          {evalResult && (
            <div>
              <Badge tone={evalResult.allowed ? "ok" : "bad"}>
                {evalResult.allowed
                  ? t("ce.common.allowed", { defaultValue: "Allowed" })
                  : t("ce.common.denied", { defaultValue: "Denied" })}
              </Badge>{" "}
              {evalResult.reason}
            </div>
          )}
        </Stack>
      </SettingsCard>
    </Stack>
  );
};
