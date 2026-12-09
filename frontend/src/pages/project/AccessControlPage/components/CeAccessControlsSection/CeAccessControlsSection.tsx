import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Trash2Icon } from "lucide-react";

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
  ProjectPermissionActions,
  ProjectPermissionIdentityActions,
  ProjectPermissionMemberActions,
  ProjectPermissionSub,
  useProject,
  useProjectPermission,
  useUser
} from "@app/context";
import {
  getCeErrorMessage,
  TCeEvaluateResult,
  useAssignCeProjectRole,
  useCreateCeProjectPrivilege,
  useCreateCeProjectRole,
  useDeleteCeProjectPrivilege,
  useDeleteCeProjectRole,
  useEvaluateCeProjectPermission,
  useListCeProjectPrivileges,
  useListCeProjectRoleAssignments,
  useListCeProjectRoles,
  useUnassignCeProjectRole,
  useUpdateCeProjectPrivilege,
  useUpdateCeProjectRole
} from "@app/hooks/api/accessControlCe";

export const CeAccessControlsSection = () => {
  const { t } = useTranslation();
  const { projectId } = useProject();
  const { user } = useUser();
  const { permission } = useProjectPermission();

  const canCreateRole = permission.can(ProjectPermissionActions.Create, ProjectPermissionSub.Role);
  const canEditRole = permission.can(ProjectPermissionActions.Edit, ProjectPermissionSub.Role);
  const canDeleteRole = permission.can(ProjectPermissionActions.Delete, ProjectPermissionSub.Role);
  const canEditPrivileges =
    permission.can(ProjectPermissionMemberActions.Edit, ProjectPermissionSub.Member) ||
    permission.can(ProjectPermissionIdentityActions.Edit, ProjectPermissionSub.Identity);

  const { data: roles = [] } = useListCeProjectRoles(projectId);
  const { mutateAsync: createRole, isPending: isCreatingRole } = useCreateCeProjectRole();
  const { mutateAsync: updateRole } = useUpdateCeProjectRole();
  const { mutateAsync: deleteRole } = useDeleteCeProjectRole();
  const { mutateAsync: assignRole } = useAssignCeProjectRole();
  const { mutateAsync: unassignRole } = useUnassignCeProjectRole();

  const { data: privileges = [] } = useListCeProjectPrivileges(projectId);
  const { mutateAsync: createPrivilege, isPending: isCreatingPriv } =
    useCreateCeProjectPrivilege();
  const { mutateAsync: updatePrivilege } = useUpdateCeProjectPrivilege();
  const { mutateAsync: deletePrivilege } = useDeleteCeProjectPrivilege();

  const { mutateAsync: evaluatePermission, isPending: isEvaluating } =
    useEvaluateCeProjectPermission();

  const [roleName, setRoleName] = useState("");
  const [roleSlug, setRoleSlug] = useState("");
  const [roleEnv, setRoleEnv] = useState("dev");
  const [roleEffect, setRoleEffect] = useState<"allow" | "deny">("allow");
  const [editingRoleId, setEditingRoleId] = useState<string | null>(null);
  const [editingRoleName, setEditingRoleName] = useState("");
  const [selectedRoleId, setSelectedRoleId] = useState("");
  const [assignActorType, setAssignActorType] = useState<"user" | "identity" | "group">("user");
  const [assignActorId, setAssignActorId] = useState("");
  const [assignIsTemporary, setAssignIsTemporary] = useState(false);
  const [assignTempRange, setAssignTempRange] = useState("2h");
  const [extraRules, setExtraRules] = useState<
    Array<{ action: string; subject: string; environment: string; effect: "allow" | "deny" }>
  >([]);
  const { data: roleAssignments = [] } = useListCeProjectRoleAssignments(projectId, selectedRoleId);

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

  const handleCreateRole = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!roleName.trim() || !roleSlug.trim()) return;
    try {
      await createRole({
        projectId,
        name: roleName.trim(),
        slug: roleSlug.trim(),
        description: `Read secrets in ${roleEnv}`,
        permissions: [
          {
            action: ["readValue", "describeSecret"],
            subject: "secrets",
            conditions: { environment: roleEnv.trim() || "dev" },
            inverted: roleEffect === "deny"
          },
          ...extraRules.map((r) => ({
            action: [r.action.trim() || "readValue"],
            subject: r.subject.trim() || "secrets",
            conditions: r.environment.trim() ? { environment: r.environment.trim() } : undefined,
            inverted: r.effect === "deny"
          }))
        ]
      });
      setRoleName("");
      setRoleSlug("");
      setExtraRules([]);
      createNotification({
        type: "success",
        text: t("ce.projectAccess.roleCreated", { defaultValue: "Custom role created." })
      });
    } catch (err) {
      createNotification({
        type: "error",
        text: getCeErrorMessage(
          err,
          t("ce.projectAccess.createRoleFailed", {
            defaultValue: "Failed to create custom role."
          })
        )
      });
    }
  };

  const handleCreatePrivilege = async (e: React.FormEvent) => {
    e.preventDefault();
    const targetActorId = privActorId.trim() || user?.id;
    if (!privName.trim() || !targetActorId) return;
    try {
      await createPrivilege({
        projectId,
        actorType: privActorType,
        actorId: targetActorId,
        name: privName.trim(),
        isTemporary: Boolean(privRange.trim()),
        temporaryRange: privRange.trim() || null,
        temporaryAccessStartTime: privRange.trim() ? new Date().toISOString() : null,
        permissions: [
          {
            action: ["readValue", "describeSecret"],
            subject: "secrets",
            conditions: { environment: "dev" }
          }
        ]
      });
      setPrivName("");
      createNotification({
        type: "success",
        text: t("ce.projectAccess.privilegeGranted", {
          defaultValue: "Additional privilege granted."
        })
      });
    } catch (err) {
      createNotification({
        type: "error",
        text: getCeErrorMessage(
          err,
          t("ce.projectAccess.grantPrivilegeFailed", {
            defaultValue: "Failed to grant additional privilege."
          })
        )
      });
    }
  };

  const handleEvaluate = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await evaluatePermission({
        projectId,
        action: evalAction.trim(),
        subject: evalSubject.trim(),
        fields: evalEnv.trim() ? { environment: evalEnv.trim() } : undefined
      });
      setEvalResult(res);
    } catch (err) {
      createNotification({
        type: "error",
        text: getCeErrorMessage(
          err,
          t("ce.projectAccess.evaluateFailed", {
            defaultValue: "Failed to evaluate permission."
          })
        )
      });
    }
  };

  return (
    <div className="mt-6 space-y-6" data-testid="ce-access-controls-section">
      <Card>
        <CardHeader>
          <CardTitle>
            {t("ce.projectAccess.rolesTitle", { defaultValue: "CE Custom Roles" })}
          </CardTitle>
          <CardDescription>
            {t("ce.projectAccess.rolesDescription", {
              defaultValue:
                "Create fine-grained project roles backed by CASL permission rules without enterprise plan gates."
            })}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <form onSubmit={handleCreateRole} className="grid max-w-3xl grid-cols-1 gap-3 sm:grid-cols-5">
            <Field>
              <FieldLabel htmlFor="ce-role-name">
                {t("ce.projectAccess.roleNameLabel", { defaultValue: "Name" })}
              </FieldLabel>
              <Input
                id="ce-role-name"
                placeholder={t("ce.projectAccess.roleNamePlaceholder", {
                  defaultValue: "Dev Reader"
                })}
                value={roleName}
                onChange={(e) => setRoleName(e.target.value)}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="ce-role-slug">
                {t("ce.projectAccess.roleSlugLabel", { defaultValue: "Slug" })}
              </FieldLabel>
              <Input
                id="ce-role-slug"
                placeholder={t("ce.projectAccess.roleSlugPlaceholder", {
                  defaultValue: "dev-reader"
                })}
                value={roleSlug}
                onChange={(e) => setRoleSlug(e.target.value)}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="ce-role-env">
                {t("ce.projectAccess.environmentLabel", { defaultValue: "Environment" })}
              </FieldLabel>
              <Input
                id="ce-role-env"
                placeholder="dev"
                value={roleEnv}
                onChange={(e) => setRoleEnv(e.target.value)}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="ce-role-effect">
                {t("ce.common.effect", { defaultValue: "Effect" })}
              </FieldLabel>
              <select
                id="ce-role-effect"
                className="h-9 w-full rounded-md border border-border bg-container px-2 text-sm text-foreground"
                value={roleEffect}
                onChange={(e) => setRoleEffect(e.target.value as "allow" | "deny")}
              >
                <option value="allow">{t("ce.common.allow", { defaultValue: "Allow" })}</option>
                <option value="deny">
                  {t("ce.common.denyCannot", { defaultValue: "Deny (cannot)" })}
                </option>
              </select>
            </Field>
            <div className="flex items-end gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() =>
                  setExtraRules((prev) => [
                    ...prev,
                    { action: "readValue", subject: "secrets", environment: roleEnv || "dev", effect: "allow" }
                  ])
                }
              >
                + {t("ce.projectAccess.addRule", { defaultValue: "Rule" })}
              </Button>
              <Button type="submit" isPending={isCreatingRole} isDisabled={!canCreateRole}>
                {t("ce.projectAccess.createRoleButton", { defaultValue: "Create Role" })}
              </Button>
            </div>
          </form>
          {extraRules.length > 0 && (
            <div className="space-y-2 rounded-md border border-border p-3 text-xs">
              <div className="font-medium text-muted">
                {t("ce.projectAccess.additionalRulesTitle", {
                  defaultValue: "Additional Permission Rules"
                })}
              </div>
              {extraRules.map((rule, idx) => (
                <div key={idx} className="flex flex-wrap items-center gap-2">
                  <Input
                    value={rule.action}
                    placeholder="action (e.g. create)"
                    className="w-36"
                    onChange={(e) =>
                      setExtraRules((prev) =>
                        prev.map((r, i) => (i === idx ? { ...r, action: e.target.value } : r))
                      )
                    }
                  />
                  <Input
                    value={rule.subject}
                    placeholder="subject (e.g. secrets)"
                    className="w-32"
                    onChange={(e) =>
                      setExtraRules((prev) =>
                        prev.map((r, i) => (i === idx ? { ...r, subject: e.target.value } : r))
                      )
                    }
                  />
                  <Input
                    value={rule.environment}
                    placeholder="env (e.g. prod)"
                    className="w-28"
                    onChange={(e) =>
                      setExtraRules((prev) =>
                        prev.map((r, i) => (i === idx ? { ...r, environment: e.target.value } : r))
                      )
                    }
                  />
                  <select
                    className="h-9 rounded-md border border-border bg-container px-2 text-xs text-foreground"
                    value={rule.effect}
                    onChange={(e) =>
                      setExtraRules((prev) =>
                        prev.map((r, i) =>
                          i === idx ? { ...r, effect: e.target.value as "allow" | "deny" } : r
                        )
                      )
                    }
                  >
                    <option value="allow">{t("ce.common.allow", { defaultValue: "Allow" })}</option>
                    <option value="deny">
                      {t("ce.common.denyCannot", { defaultValue: "Deny (cannot)" })}
                    </option>
                  </select>
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    onClick={() => setExtraRules((prev) => prev.filter((_, i) => i !== idx))}
                  >
                    Remove
                  </Button>
                </div>
              ))}
            </div>
          )}

          <div className="space-y-2" data-testid="ce-custom-roles-list">
            {roles.map((role) => (
              <div
                key={role.id}
                className="flex items-center justify-between gap-2 rounded-md border border-border px-3 py-2 text-sm"
              >
                <div className="flex items-center gap-2">
                  {editingRoleId === role.id ? (
                    <>
                      <Input
                        value={editingRoleName}
                        onChange={(e) => setEditingRoleName(e.target.value)}
                        className="h-8 w-44"
                      />
                      <Button
                        size="xs"
                        onClick={async () => {
                          if (!editingRoleName.trim()) return;
                          try {
                            await updateRole({
                              projectId,
                              roleId: role.id,
                              name: editingRoleName.trim()
                            });
                            setEditingRoleId(null);
                            createNotification({
                              type: "success",
                              text: t("ce.projectAccess.roleUpdated", {
                                slug: role.slug,
                                defaultValue: "Updated role {{slug}}."
                              })
                            });
                          } catch (err) {
                            createNotification({
                              type: "error",
                              text: getCeErrorMessage(
                                err,
                                t("ce.projectAccess.updateRoleFailed", {
                                  defaultValue: "Failed to update role."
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
                    onClick={() => setSelectedRoleId(selectedRoleId === role.id ? "" : role.id)}
                  >
                    {t("ce.common.assign", { defaultValue: "Assign" })}
                  </Button>
                  {canEditRole && (
                    <Button
                      variant="ghost"
                      size="xs"
                      onClick={() => {
                        setEditingRoleId(role.id);
                        setEditingRoleName(role.name);
                      }}
                    >
                      {t("ce.common.rename", { defaultValue: "Rename" })}
                    </Button>
                  )}
                  {canDeleteRole && (
                    <IconButton
                      variant="ghost"
                      size="xs"
                      aria-label={t("ce.projectAccess.deleteRoleAria", {
                        slug: role.slug,
                        defaultValue: "Delete role {{slug}}"
                      })}
                      onClick={async () => {
                        try {
                          await deleteRole({ projectId, roleId: role.id });
                          if (selectedRoleId === role.id) setSelectedRoleId("");
                          createNotification({
                            type: "success",
                            text: t("ce.projectAccess.roleDeleted", {
                              slug: role.slug,
                              defaultValue: "Deleted role {{slug}}."
                            })
                          });
                        } catch (err) {
                          createNotification({
                            type: "error",
                            text: getCeErrorMessage(
                              err,
                              t("ce.projectAccess.deleteRoleFailed", {
                                defaultValue: "Failed to delete role."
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

          {selectedRoleId && (
            <div
              className="space-y-3 rounded-md border border-border p-3 text-sm"
              data-testid="ce-role-assignments"
            >
              <div className="font-medium">
                {t("ce.projectAccess.roleAssignmentsTitle", { defaultValue: "Role Assignments" })}
              </div>
              {canEditPrivileges && (
                <form
                  className="flex flex-wrap items-end gap-2"
                  onSubmit={async (e) => {
                    e.preventDefault();
                    const targetId = assignActorId.trim() || (assignActorType === "user" ? user?.id : "");
                    if (!targetId) return;
                    try {
                      await assignRole({
                        projectId,
                        roleId: selectedRoleId,
                        actorType: assignActorType,
                        actorId: targetId,
                        ...(assignIsTemporary && assignTempRange.trim()
                          ? { isTemporary: true, temporaryRange: assignTempRange.trim() }
                          : {})
                      });
                      setAssignActorId("");
                      createNotification({
                        type: "success",
                        text: t("ce.projectAccess.roleAssigned", {
                          defaultValue: "Role assigned."
                        })
                      });
                    } catch (err) {
                      createNotification({
                        type: "error",
                        text: getCeErrorMessage(
                          err,
                          t("ce.projectAccess.assignRoleFailed", {
                            defaultValue: "Failed to assign role."
                          })
                        )
                      });
                    }
                  }}
                >
                  <select
                    aria-label={t("ce.projectAccess.assignmentActorTypeAria", {
                      defaultValue: "Assignment actor type"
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
                  <label className="flex items-center gap-1.5 text-xs text-muted">
                    <input
                      type="checkbox"
                      checked={assignIsTemporary}
                      onChange={(e) => setAssignIsTemporary(e.target.checked)}
                    />
                    {t("ce.projectAccess.temporaryLabel", { defaultValue: "Temporary" })}
                  </label>
                  {assignIsTemporary && (
                    <Input
                      placeholder="2h / 7d"
                      value={assignTempRange}
                      onChange={(e) => setAssignTempRange(e.target.value)}
                      className="w-24"
                    />
                  )}
                  <Button type="submit" size="sm">
                    {t("ce.projectAccess.assignRoleButton", { defaultValue: "Assign Role" })}
                  </Button>
                </form>
              )}
              {roleAssignments.length === 0 ? (
                <div className="text-muted">
                  {t("ce.common.noAssignments", { defaultValue: "No assignments yet." })}
                </div>
              ) : (
                <div className="space-y-1">
                  {roleAssignments.map((a) => (
                    <div key={a.id} className="flex items-center justify-between">
                      <span>
                        {a.actorType}: {a.actorId}
                      </span>
                      {canEditPrivileges && (
                        <Button
                          variant="ghost"
                          size="xs"
                          onClick={async () => {
                            try {
                              await unassignRole({
                                projectId,
                                roleId: selectedRoleId,
                                actorType: a.actorType,
                                actorId: a.actorId
                              });
                              createNotification({
                                type: "success",
                                text: t("ce.projectAccess.roleUnassigned", {
                                  defaultValue: "Role unassigned."
                                })
                              });
                            } catch (err) {
                              createNotification({
                                type: "error",
                                text: getCeErrorMessage(
                                  err,
                                  t("ce.projectAccess.unassignRoleFailed", {
                                    defaultValue: "Failed to unassign role."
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

      <Card>
        <CardHeader>
          <CardTitle>
            {t("ce.projectAccess.privilegesTitle", { defaultValue: "CE Additional Privileges" })}
          </CardTitle>
          <CardDescription>
            {t("ce.projectAccess.privilegesDescription", {
              defaultValue:
                "Grant permanent or time-bound temporary permissions directly to project members."
            })}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <form
            onSubmit={handleCreatePrivilege}
            className="grid max-w-3xl grid-cols-1 gap-3 sm:grid-cols-5"
          >
            <Field>
              <FieldLabel htmlFor="ce-priv-name">
                {t("ce.projectAccess.privilegeNameLabel", { defaultValue: "Privilege Name" })}
              </FieldLabel>
              <Input
                id="ce-priv-name"
                placeholder="temp-dev-read"
                value={privName}
                onChange={(e) => setPrivName(e.target.value)}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="ce-priv-range">
                {t("ce.projectAccess.durationLabel", { defaultValue: "Duration (e.g. 1h, 7d)" })}
              </FieldLabel>
              <Input
                id="ce-priv-range"
                placeholder={t("ce.projectAccess.durationPlaceholder", {
                  defaultValue: "1h (blank = permanent)"
                })}
                value={privRange}
                onChange={(e) => setPrivRange(e.target.value)}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="ce-priv-actor-type">
                {t("ce.projectAccess.actorTypeLabel", { defaultValue: "Actor Type" })}
              </FieldLabel>
              <select
                id="ce-priv-actor-type"
                className="h-9 w-full rounded-md border border-border bg-container px-2 text-sm text-foreground"
                value={privActorType}
                onChange={(e) => setPrivActorType(e.target.value as "user" | "identity")}
              >
                <option value="user">{t("ce.common.user", { defaultValue: "User" })}</option>
                <option value="identity">
                  {t("ce.common.identity", { defaultValue: "Identity" })}
                </option>
              </select>
            </Field>
            <Field>
              <FieldLabel htmlFor="ce-priv-actor-id">
                {t("ce.projectAccess.actorIdOptionalLabel", {
                  defaultValue: "Actor UUID (optional)"
                })}
              </FieldLabel>
              <Input
                id="ce-priv-actor-id"
                placeholder={t("ce.projectAccess.actorIdOptionalPlaceholder", {
                  defaultValue: "Defaults to current user"
                })}
                value={privActorId}
                onChange={(e) => setPrivActorId(e.target.value)}
              />
            </Field>
            <div className="flex items-end">
              <Button type="submit" isPending={isCreatingPriv} isDisabled={!canEditPrivileges}>
                {t("ce.projectAccess.grantPrivilegeButton", { defaultValue: "Grant Privilege" })}
              </Button>
            </div>
          </form>

          <div className="space-y-2" data-testid="ce-privileges-list">
            {privileges.map((priv) => (
              <div
                key={priv.id}
                className="flex items-center justify-between gap-2 rounded-md border border-border px-3 py-2 text-sm"
              >
                <div className="flex items-center gap-2">
                  {editingPrivId === priv.id ? (
                    <>
                      <Input
                        value={editingPrivName}
                        onChange={(e) => setEditingPrivName(e.target.value)}
                        className="h-8 w-44"
                      />
                      <Button
                        size="xs"
                        onClick={async () => {
                          if (!editingPrivName.trim()) return;
                          try {
                            await updatePrivilege({
                              projectId,
                              privilegeId: priv.id,
                              name: editingPrivName.trim()
                            });
                            setEditingPrivId(null);
                            createNotification({
                              type: "success",
                              text: t("ce.projectAccess.privilegeUpdated", {
                                name: editingPrivName.trim(),
                                defaultValue: "Updated privilege {{name}}."
                              })
                            });
                          } catch (err) {
                            createNotification({
                              type: "error",
                              text: getCeErrorMessage(
                                err,
                                t("ce.projectAccess.updatePrivilegeFailed", {
                                  defaultValue: "Failed to update privilege."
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
                      <span className="font-medium">{priv.name}</span>
                      <Badge variant={priv.isTemporary ? "info" : "neutral"}>
                        {priv.isTemporary
                          ? t("ce.projectAccess.temporaryBadge", {
                              range: priv.temporaryRange ?? "",
                              defaultValue: "Temporary ({{range}})"
                            })
                          : t("ce.projectAccess.permanentBadge", { defaultValue: "Permanent" })}
                      </Badge>
                    </>
                  )}
                </div>
                {canEditPrivileges && (
                  <div className="flex items-center gap-1">
                    <Button
                      variant="ghost"
                      size="xs"
                      onClick={() => {
                        setEditingPrivId(priv.id);
                        setEditingPrivName(priv.name);
                      }}
                    >
                      {t("ce.common.rename", { defaultValue: "Rename" })}
                    </Button>
                    <IconButton
                      variant="ghost"
                      size="xs"
                      aria-label={t("ce.projectAccess.deletePrivilegeAria", {
                        name: priv.name,
                        defaultValue: "Delete privilege {{name}}"
                      })}
                      onClick={async () => {
                        try {
                          await deletePrivilege({ projectId, privilegeId: priv.id });
                          createNotification({
                            type: "success",
                            text: t("ce.projectAccess.privilegeDeleted", {
                              name: priv.name,
                              defaultValue: "Deleted privilege {{name}}."
                            })
                          });
                        } catch (err) {
                          createNotification({
                            type: "error",
                            text: getCeErrorMessage(
                              err,
                              t("ce.projectAccess.deletePrivilegeFailed", {
                                defaultValue: "Failed to delete privilege."
                              })
                            )
                          });
                        }
                      }}
                    >
                      <Trash2Icon />
                    </IconButton>
                  </div>
                )}
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>
            {t("ce.projectAccess.evaluatorTitle", { defaultValue: "CE Permission Evaluator" })}
          </CardTitle>
          <CardDescription>
            {t("ce.projectAccess.evaluatorDescription", {
              defaultValue:
                "Verify whether your current actor is allowed to perform an action on a project resource."
            })}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <form
            onSubmit={handleEvaluate}
            className="grid max-w-2xl grid-cols-1 gap-3 sm:grid-cols-4"
          >
            <Field>
              <FieldLabel htmlFor="ce-eval-action">
                {t("ce.common.action", { defaultValue: "Action" })}
              </FieldLabel>
              <Input
                id="ce-eval-action"
                value={evalAction}
                onChange={(e) => setEvalAction(e.target.value)}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="ce-eval-subject">
                {t("ce.common.subject", { defaultValue: "Subject" })}
              </FieldLabel>
              <Input
                id="ce-eval-subject"
                value={evalSubject}
                onChange={(e) => setEvalSubject(e.target.value)}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="ce-eval-env">
                {t("ce.projectAccess.environmentLabel", { defaultValue: "Environment" })}
              </FieldLabel>
              <Input
                id="ce-eval-env"
                value={evalEnv}
                onChange={(e) => setEvalEnv(e.target.value)}
              />
            </Field>
            <div className="flex items-end">
              <Button type="submit" isPending={isEvaluating}>
                {t("ce.projectAccess.evaluateButton", { defaultValue: "Evaluate" })}
              </Button>
            </div>
          </form>

          {evalResult && (
            <div
              data-testid="ce-eval-result"
              className="flex items-center gap-2 rounded-md border border-border bg-container px-3 py-2 text-sm"
            >
              <Badge variant={evalResult.allowed ? "success" : "danger"}>
                {evalResult.allowed
                  ? t("ce.common.allowed", { defaultValue: "Allowed" })
                  : t("ce.common.denied", { defaultValue: "Denied" })}
              </Badge>
              <span>{evalResult.reason}</span>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
};
