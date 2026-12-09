import { useState } from "react";
import { useTranslation } from "react-i18next";
import { subject } from "@casl/ability";
import { Link, linkOptions } from "@tanstack/react-router";
import { format } from "date-fns";
import {
  BanIcon,
  ClockIcon,
  CopyIcon,
  EyeIcon,
  EyeOffIcon,
  GitCompareArrowsIcon,
  HardDriveIcon,
  RotateCcwIcon,
  ServerCogIcon,
  Trash2Icon,
  UserIcon
} from "lucide-react";
import { twMerge } from "tailwind-merge";

import { createNotification } from "@app/components/notifications";
import { ProjectPermissionCan } from "@app/components/permissions";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogMedia,
  AlertDialogTitle,
  Badge,
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
  IconButton,
  Skeleton,
  Tooltip,
  TooltipContent,
  TooltipTrigger
} from "@app/components/v3";
import { ProjectPermissionActions, ProjectPermissionSub, useProject } from "@app/context";
import {
  useGetSecretVersion,
  useGetSecretVersionDiff,
  useRedactSecretValue,
  useRollbackSecretVersion
} from "@app/hooks/api";
import { ActorType } from "@app/hooks/api/auditLogs/enums";
import { showSecretWriteErrors } from "@app/hooks/api/secrets/errors";
import { fetchSecretVersionValue } from "@app/hooks/api/secrets/queries";
import { SecretVersions } from "@app/hooks/api/types";

type Props = {
  secretId: string;
  secretKey: string;
  environment: string;
  secretPath: string;
  isRotatedSecret: boolean;
  canReadValue: boolean;
};

type VersionItemProps = {
  secretId: string;
  secretKey: string;
  environment: string;
  secretPath: string;
  version: SecretVersions;
  currentVersion: number;
  isRotatedSecret: boolean;
  canReadValue: boolean;
  onRestoreSuccess: () => void;
  isLast: boolean;
};

const formatDiffValue = (
  side: { isRedacted: boolean; secretValueHidden: boolean; value: string | null },
  visible: boolean
) => {
  if (side.isRedacted) return "[REDACTED]";
  if (side.secretValueHidden) return "[HIDDEN]";
  return visible ? (side.value ?? "") : "••••••••••••";
};

function VersionItem({
  secretId,
  secretKey,
  environment,
  secretPath,
  version,
  currentVersion,
  isRotatedSecret,
  canReadValue,
  onRestoreSuccess,
  isLast
}: VersionItemProps) {
  const { t } = useTranslation();
  const { currentProject } = useProject();
  const { mutateAsync: rollbackSecretVersion, isPending: isRestoring } =
    useRollbackSecretVersion();
  const { mutateAsync: redactSecretValue, isPending: isRedacting } = useRedactSecretValue();

  const [secretValue, setSecretValue] = useState<string | null>(null);
  const [isValueVisible, setIsValueVisible] = useState(false);
  const [isFetchingValue, setIsFetchingValue] = useState(false);
  const [isRestoreDialogOpen, setIsRestoreDialogOpen] = useState(false);
  const [isRedactDialogOpen, setIsRedactDialogOpen] = useState(false);
  const [isDiffOpen, setIsDiffOpen] = useState(false);
  const [isDiffValueVisible, setIsDiffValueVisible] = useState(false);

  const isCurrentVersion = version.version === currentVersion;
  const canRestore = !isRotatedSecret && canReadValue && !isCurrentVersion;
  const { data: versionDiff, isPending: isDiffLoading } = useGetSecretVersionDiff(
    {
      secretId,
      fromVersion: version.version,
      toVersion: currentVersion
    },
    { enabled: isDiffOpen && !isCurrentVersion }
  );

  const getModifiedByName = (
    userType: string | undefined | null,
    userName: string | null | undefined
  ) => {
    switch (userType) {
      case ActorType.PLATFORM:
        return "System";
      case ActorType.IDENTITY:
        return userName || "Deleted Identity";
      case ActorType.USER:
        return userName || "Deleted User";
      default:
        return "Unknown";
    }
  };

  const handleFetchSecretValue = async () => {
    if (secretValue !== null) return secretValue;
    try {
      setIsFetchingValue(true);
      const value = await fetchSecretVersionValue(secretId, version.version);
      setSecretValue(value);
      return value;
    } catch (e) {
      console.error(e);
      createNotification({ type: "error", text: "Failed to fetch secret version value" });
      throw e;
    } finally {
      setIsFetchingValue(false);
    }
  };

  const getActorLink = (actor: NonNullable<SecretVersions["actor"]>) => {
    if (!actor.membershipId || !actor.actorId) return null;
    const params = { orgId: currentProject.orgId, projectId: currentProject.id };

    if (actor.actorType === ActorType.USER && actor.groupId) {
      return linkOptions({
        to: "/organizations/$orgId/projects/secret-management/$projectId/groups/$groupId",
        params: { ...params, groupId: actor.groupId },
        search: { username: actor.name ?? undefined }
      });
    }
    if (actor.actorType === ActorType.USER) {
      return linkOptions({
        to: "/organizations/$orgId/projects/secret-management/$projectId/members/$membershipId",
        params: { ...params, membershipId: actor.membershipId }
      });
    }
    if (actor.actorType === ActorType.IDENTITY) {
      return linkOptions({
        to: "/organizations/$orgId/projects/secret-management/$projectId/identities/$identityId",
        params: { ...params, identityId: actor.actorId }
      });
    }
    return null;
  };

  const actorLink = version.actor ? getActorLink(version.actor) : null;
  const actorName = version.actor
    ? getModifiedByName(version.actor.actorType, version.actor.name)
    : "";

  const handleToggleVisibility = async () => {
    if (!isValueVisible) {
      await handleFetchSecretValue();
    }
    setIsValueVisible(!isValueVisible);
  };

  const handleCopyValue = async () => {
    try {
      const value = await handleFetchSecretValue();
      await navigator.clipboard.writeText(value || "");
      createNotification({ type: "success", text: "Value copied to clipboard" });
    } catch {
      // Error notification already handled in handleFetchSecretValue
    }
  };

  const handleRestore = async () => {
    const result = await rollbackSecretVersion({
      secretId,
      version: version.version,
      allowRedacted: Boolean(version.isRedacted),
      projectId: currentProject.id,
      environment,
      secretPath
    }).catch((error: unknown) => {
      showSecretWriteErrors([{ error }]);
      return undefined;
    });
    if (!result) return;

    createNotification({
      type: "success",
      text: `Secret restored to version ${result.restoredFromVersion} (now v${result.secret.version})`
    });

    setIsRestoreDialogOpen(false);
    onRestoreSuccess();
  };

  const handleRedact = async () => {
    await redactSecretValue({ versionId: version.id, secretId });
    createNotification({
      type: "success",
      text: "The secret value has been redacted successfully and is no longer persisted or viewable."
    });
    setIsRedactDialogOpen(false);
    onRestoreSuccess();
  };

  return (
    <div className="relative flex gap-4">
      {/* Timeline indicator */}
      <div className="relative flex flex-col items-center">
        <div
          className={`absolute top-2 left-0 size-3 rounded-full border-2 ${
            isCurrentVersion ? "border-info/60 bg-info/10" : "border-border bg-transparent"
          }`}
        />
        {!isLast && <div className="absolute top-5 -bottom-2 left-[5.5px] w-px bg-border" />}
      </div>

      {/* Content */}
      <div className="flex-1 pb-6 pl-2">
        {/* Header row */}
        <div className="mb-2 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <span
              className={twMerge(
                "text-sm font-semibold",
                isCurrentVersion && "text-info",
                version.isRedacted && "text-muted",
                !isCurrentVersion && !version.isRedacted && "text-foreground"
              )}
            >
              v{version.version}
            </span>
            {isCurrentVersion && <Badge variant="info">Current</Badge>}
            {version.isRedacted && (
              <Badge variant="neutral" className="gap-1">
                <EyeOffIcon className="size-3" />
                Redacted
              </Badge>
            )}
            <div className="flex items-center gap-1 text-xs text-muted">
              <ClockIcon className="size-3" />
              {format(new Date(version.createdAt), "MMM d, yyyy, h:mm a")}
            </div>
          </div>

          {/* Actions */}
          {canReadValue && (
            <div className="flex items-center gap-1">
              <AlertDialog open={isRestoreDialogOpen} onOpenChange={setIsRestoreDialogOpen}>
                <AlertDialogContent>
                  <AlertDialogHeader>
                    <AlertDialogMedia>
                      <RotateCcwIcon />
                    </AlertDialogMedia>
                    <AlertDialogTitle>Restore Secret Version</AlertDialogTitle>
                    <AlertDialogDescription>
                      Are you sure you want to restore this secret to version {version.version}?
                      This will overwrite the current value.
                      {version.isRedacted && (
                        <span className="mt-2 block text-danger">
                          Note: This version was redacted, so the value will be set to empty.
                        </span>
                      )}
                    </AlertDialogDescription>
                  </AlertDialogHeader>
                  <AlertDialogFooter>
                    <AlertDialogCancel>Cancel</AlertDialogCancel>
                    <AlertDialogAction onClick={handleRestore}>Restore</AlertDialogAction>
                  </AlertDialogFooter>
                </AlertDialogContent>
              </AlertDialog>
              <AlertDialog open={isRedactDialogOpen} onOpenChange={setIsRedactDialogOpen}>
                <AlertDialogContent>
                  <AlertDialogHeader>
                    <AlertDialogMedia>
                      <Trash2Icon />
                    </AlertDialogMedia>
                    <AlertDialogTitle>Redact Secret Version</AlertDialogTitle>
                    <AlertDialogDescription>
                      Are you sure you want to redact the secret value on version {version.version}?
                      This action is irreversible.
                    </AlertDialogDescription>
                  </AlertDialogHeader>
                  <AlertDialogFooter>
                    <AlertDialogCancel>Cancel</AlertDialogCancel>
                    <AlertDialogAction variant="danger" onClick={handleRedact}>
                      Redact
                    </AlertDialogAction>
                  </AlertDialogFooter>
                </AlertDialogContent>
              </AlertDialog>

              {!version.secretValueHidden && !version.isRedacted && (
                <>
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <IconButton
                        variant="ghost"
                        size="xs"
                        onClick={handleCopyValue}
                        isDisabled={isFetchingValue}
                      >
                        <CopyIcon />
                      </IconButton>
                    </TooltipTrigger>
                    <TooltipContent>Copy Value</TooltipContent>
                  </Tooltip>
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <IconButton
                        variant="ghost"
                        size="xs"
                        onClick={handleToggleVisibility}
                        isDisabled={isFetchingValue}
                      >
                        {isValueVisible ? <EyeOffIcon /> : <EyeIcon />}
                      </IconButton>
                    </TooltipTrigger>
                    <TooltipContent>{isValueVisible ? "Hide Value" : "Show Value"}</TooltipContent>
                  </Tooltip>
                </>
              )}
              {!isCurrentVersion && (
                <Tooltip>
                  <TooltipTrigger asChild>
                    <IconButton
                      variant="ghost"
                      size="xs"
                      aria-label={`Compare v${version.version} with v${currentVersion}`}
                      onClick={() => {
                        setIsDiffOpen((prev) => {
                          if (prev) setIsDiffValueVisible(false);
                          return !prev;
                        });
                      }}
                    >
                      <GitCompareArrowsIcon />
                    </IconButton>
                  </TooltipTrigger>
                  <TooltipContent>
                    {isDiffOpen ? "Hide Diff" : `Compare with v${currentVersion}`}
                  </TooltipContent>
                </Tooltip>
              )}
              {canRestore && (
                <ProjectPermissionCan
                  I={ProjectPermissionActions.Edit}
                  a={subject(ProjectPermissionSub.Secrets, {
                    environment,
                    secretPath,
                    secretName: secretKey,
                    secretTags: ["*"]
                  })}
                >
                  {(isAllowed) => (
                    <Tooltip>
                      <TooltipTrigger>
                        <IconButton
                          variant="ghost"
                          size="xs"
                          aria-label={`Restore version v${version.version}`}
                          onClick={() => setIsRestoreDialogOpen(true)}
                          isDisabled={isRestoring || isFetchingValue || !isAllowed}
                        >
                          <RotateCcwIcon />
                        </IconButton>
                      </TooltipTrigger>
                      <TooltipContent>
                        {isAllowed ? "Restore Version" : "Access Denied"}
                      </TooltipContent>
                    </Tooltip>
                  )}
                </ProjectPermissionCan>
              )}
              {!isRotatedSecret && !version.isRedacted && !isCurrentVersion && (
                <ProjectPermissionCan
                  I={ProjectPermissionActions.Edit}
                  a={subject(ProjectPermissionSub.Secrets, {
                    environment,
                    secretPath,
                    secretName: secretKey,
                    secretTags: ["*"]
                  })}
                >
                  {(isAllowed) => (
                    <Tooltip>
                      <TooltipTrigger>
                        <IconButton
                          variant="ghost"
                          size="xs"
                          aria-label={`Redact version v${version.version}`}
                          className="hover:text-danger"
                          onClick={() => setIsRedactDialogOpen(true)}
                          isDisabled={isRedacting || !isAllowed}
                        >
                          <Trash2Icon />
                        </IconButton>
                      </TooltipTrigger>
                      <TooltipContent>
                        {isAllowed ? "Redact Secret Value" : "Access Denied"}
                      </TooltipContent>
                    </Tooltip>
                  )}
                </ProjectPermissionCan>
              )}
            </div>
          )}
        </div>

        {/* Value input display */}
        {version.isRedacted ? (
          <>
            <div className="mb-2 min-w-0 rounded-md border border-border bg-container px-3 py-2 font-mono text-sm text-foreground">
              <span className="blur-sm select-none">xxxxxxxxxxxxxxxxxxxx</span>
            </div>
            {version.redactedByActor && (
              <div className="mb-1 flex items-center gap-1.5 text-xs text-muted">
                <EyeOffIcon className="size-3" />
                <span>
                  Redacted by{" "}
                  <span className="font-medium">
                    {!version.redactedByActor.projectMembershipId
                      ? `${version.redactedByActor.username || version.redactedByActor.email} (Removed from project)`
                      : version.redactedByActor.username ||
                        version.redactedByActor.email ||
                        "Unknown User"}
                  </span>
                  {version.redactedAt && (
                    <span> on {format(new Date(version.redactedAt), "MMM d, yyyy, h:mm a")}</span>
                  )}
                </span>
              </div>
            )}
          </>
        ) : (
          <Tooltip open={canReadValue && !version.secretValueHidden ? false : undefined}>
            <TooltipTrigger asChild>
              <div className="mb-2 min-w-0 rounded-md border border-border bg-container px-3 py-2 font-mono text-sm [overflow-wrap:anywhere] whitespace-pre-wrap text-foreground">
                {/* eslint-disable-next-line no-nested-ternary */}
                {isValueVisible ? (
                  isFetchingValue ? (
                    <span className="tracking-widest">••••••••••••••••••••</span>
                  ) : (
                    secretValue || <span className="text-muted-foreground">EMPTY</span>
                  )
                ) : (
                  <span className="tracking-widest">••••••••••••••••••••</span>
                )}
              </div>
            </TooltipTrigger>
            <TooltipContent>Access Denied</TooltipContent>
          </Tooltip>
        )}

        {/* Inline version diff */}
        {isDiffOpen && !isCurrentVersion && (
          <div
            data-testid={`secret-version-diff-${version.version}`}
            className="mb-2 rounded-md border border-border bg-container/60 p-3 text-xs"
          >
            <div className="mb-2 flex items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5 font-medium text-foreground">
                <span>
                  Diff v{version.version} → v{currentVersion}
                </span>
                {versionDiff?.valueChanged && (
                  <Badge variant="info">
                    {t("ce.secretVersioning.valueChanged", { defaultValue: "Value Changed" })}
                  </Badge>
                )}
                {versionDiff?.commentChanged && (
                  <Badge variant="neutral">
                    {t("ce.secretVersioning.commentChanged", { defaultValue: "Comment Changed" })}
                  </Badge>
                )}
                {versionDiff?.tagsChanged && (
                  <Badge variant="neutral">
                    {t("ce.secretVersioning.tagsChanged", { defaultValue: "Tags Changed" })}
                  </Badge>
                )}
              </div>
              {versionDiff &&
                !(versionDiff.from.secretValueHidden && versionDiff.to.secretValueHidden) && (
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <IconButton
                        variant="ghost"
                        size="xs"
                        aria-label={
                          isDiffValueVisible
                            ? t("ce.secretVersioning.hideDiffValues", {
                                defaultValue: "Hide diff values"
                              })
                            : t("ce.secretVersioning.showDiffValues", {
                                defaultValue: "Show diff values"
                              })
                        }
                        onClick={() => setIsDiffValueVisible((prev) => !prev)}
                      >
                        {isDiffValueVisible ? <EyeOffIcon /> : <EyeIcon />}
                      </IconButton>
                    </TooltipTrigger>
                    <TooltipContent>
                      {isDiffValueVisible
                        ? t("ce.secretVersioning.hideDiffValues", {
                            defaultValue: "Hide Diff Values"
                          })
                        : t("ce.secretVersioning.showDiffValues", {
                            defaultValue: "Show Diff Values"
                          })}
                    </TooltipContent>
                  </Tooltip>
                )}
            </div>
            {isDiffLoading && <Skeleton className="h-12 w-full" />}
            {!isDiffLoading && versionDiff && (
              <div className="space-y-1.5 font-mono">
                <div className="rounded bg-danger/10 px-2 py-1 text-danger">
                  - v{versionDiff.fromVersion}: {formatDiffValue(versionDiff.from, isDiffValueVisible)}
                </div>
                <div className="rounded bg-success/10 px-2 py-1 text-success">
                  + v{versionDiff.toVersion}: {formatDiffValue(versionDiff.to, isDiffValueVisible)}
                </div>
                {versionDiff.commentChanged && (
                  <div className="text-muted">
                    Comment: &ldquo;{versionDiff.from.comment}&rdquo; → &ldquo;
                    {versionDiff.to.comment}&rdquo;
                  </div>
                )}
                {versionDiff.addedTags.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1" data-testid="secret-diff-added-tags">
                    <span className="text-muted">
                      {t("ce.secretVersioning.addedTags", { defaultValue: "Added tags:" })}
                    </span>
                    {versionDiff.addedTags.map((tag) => (
                      <Badge key={tag} variant="success">
                        +{tag}
                      </Badge>
                    ))}
                  </div>
                )}
                {versionDiff.removedTags.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1" data-testid="secret-diff-removed-tags">
                    <span className="text-muted">
                      {t("ce.secretVersioning.removedTags", { defaultValue: "Removed tags:" })}
                    </span>
                    {versionDiff.removedTags.map((tag) => (
                      <Badge key={tag} variant="danger" className="line-through">
                        -{tag}
                      </Badge>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* Modified by */}
        {version.actor && (
          <div className="flex items-center gap-1.5 text-xs text-muted">
            {/* eslint-disable-next-line no-nested-ternary */}
            {version.actor.actorType === ActorType.USER ? (
              <UserIcon className="size-3" />
            ) : version.actor.actorType === ActorType.IDENTITY ? (
              <HardDriveIcon className="size-3" />
            ) : (
              <ServerCogIcon className="size-3" />
            )}
            <span>
              {version.version === 1 ? "Created" : "Modified"} by{" "}
              {actorLink ? (
                <Link {...actorLink} className="font-medium text-accent underline">
                  {actorName}
                </Link>
              ) : (
                <span className="font-medium text-accent">{actorName}</span>
              )}
            </span>
          </div>
        )}
      </div>
    </div>
  );
}

export function SecretVersionHistory({
  secretId,
  secretKey,
  environment,
  secretPath,
  isRotatedSecret,
  canReadValue
}: Props) {
  const {
    data: secretVersions,
    isLoading,
    refetch
  } = useGetSecretVersion({
    limit: 100,
    offset: 0,
    secretId
  });

  if (isLoading) {
    return (
      <div className="flex flex-col px-4 pt-4">
        {Array.from(Array(6)).map((_, index, arr) => (
          <div key={(index + 1).toString()} className="relative flex h-[122px] gap-4">
            {/* Timeline indicator skeleton */}
            <div className="relative flex flex-col items-center">
              <Skeleton className="absolute top-1.5 left-0 size-3 rounded-full" />
              {index < arr.length - 1 && (
                <div className="absolute top-4.5 -bottom-2 left-[5.5px] w-px bg-border" />
              )}
            </div>

            {/* Content skeleton */}
            <div className="flex-1 pb-6 pl-2">
              {/* Header row skeleton */}
              <div className="mb-2 flex items-center gap-2">
                <Skeleton className="h-5 w-8" />
                {index === 0 && <Skeleton className="h-5 w-16" />}
                <Skeleton className="h-4 w-36" />
              </div>

              {/* Value input skeleton */}
              <Skeleton className="mb-2 h-10 w-full rounded-md" />

              {/* Modified by skeleton */}
              <div className="flex items-center gap-1.5">
                <Skeleton className="size-3 rounded-full" />
                <Skeleton className="h-4 w-32" />
              </div>
            </div>
          </div>
        ))}
      </div>
    );
  }

  // should never happen as we disable
  if (!secretVersions || secretVersions.length === 0) {
    return (
      <Empty className="bg-transparent">
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <BanIcon />
          </EmptyMedia>
          <EmptyTitle>Access Denied</EmptyTitle>
          <EmptyDescription>
            You do not have permission to view this secrets history
          </EmptyDescription>
        </EmptyHeader>
      </Empty>
    );
  }

  const currentVersion = secretVersions[0].version;

  return (
    <div className="flex flex-col overflow-y-auto px-4 pt-4">
      {secretVersions.map((version, index) => (
        <VersionItem
          key={version.id}
          secretId={secretId}
          secretKey={secretKey}
          environment={environment}
          secretPath={secretPath}
          version={version}
          currentVersion={currentVersion}
          isRotatedSecret={isRotatedSecret}
          canReadValue={canReadValue}
          onRestoreSuccess={() => refetch()}
          isLast={index === secretVersions.length - 1}
        />
      ))}
    </div>
  );
}
