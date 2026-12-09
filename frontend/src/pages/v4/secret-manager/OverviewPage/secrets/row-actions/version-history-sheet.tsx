import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Alert } from "@infisical/cipher/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle
} from "@infisical/cipher/ui/alert-dialog";
import { Badge } from "@infisical/cipher/ui/badge";
import { Button } from "@infisical/cipher/ui/button";
import { Icon } from "@infisical/cipher/ui/icon";
import { Stack } from "@infisical/cipher/ui/layout";
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetHeader,
  SheetSubheader,
  SheetTitle
} from "@infisical/cipher/ui/sheet";
import { Skeleton } from "@infisical/cipher/ui/skeleton";
import { Spinner } from "@infisical/cipher/ui/spinner";
import { Tooltip } from "@infisical/cipher/ui/tooltip";
import { format } from "date-fns";
import { EyeOffIcon, GitCompareArrowsIcon, RotateCcwIcon, ServerCogIcon } from "lucide-react";

import { useV4Adapter } from "../../../../data/adapters";
import type { Secret, SecretVersion } from "../../secrets-model";
import { ActionButton } from "../overview-cells";

import styles from "./row-actions.module.css";

const mask = "••••••••••••••••••••";
const HIDDEN_VALUE = "<hidden-by-infisical>";
const actorIcons = { user: undefined, identity: "machine" as const, platform: ServerCogIcon };
const actorName = (version: SecretVersion) =>
  version.actorType === "platform" ? "System" : version.actor;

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
  version,
  current,
  currentVersion,
  last,
  canRead,
  editBlock,
  managed,
  onCopy,
  onRestore,
  onRedact
}: {
  secretId: string;
  version: SecretVersion;
  current: boolean;
  currentVersion: number;
  last: boolean;
  canRead: boolean;
  editBlock?: string;
  managed: boolean;
  onCopy: (value: string) => void;
  onRestore: (value: string) => void;
  onRedact: () => void;
}) {
  const { t } = useTranslation();
  const [visible, setVisible] = useState(false);
  const [diffOpen, setDiffOpen] = useState(false);
  const [diffValuesVisible, setDiffValuesVisible] = useState(false);
  const [confirm, setConfirm] = useState<"restore" | "redact">();
  const [wanted, setWanted] = useState(false);
  const copyRequested = useRef(false);
  const restoreSubmitted = useRef(false);
  const [retrying, setRetrying] = useState(false);
  const hidden = Boolean(version.secretValueHidden);
  const secretsAdapter = useV4Adapter("secrets");
  const {
    data: loaded,
    isPending: valuePending,
    error: valueError,
    refetch
  } = secretsAdapter.useSecretVersionValue(
    { secretId, version: version.version },
    {
      enabled:
        canRead && !hidden && !version.redacted && (wanted || visible || confirm === "restore")
    }
  );
  const { data: versionDiff, isPending: diffPending } = secretsAdapter.useSecretVersionDiff(
    { secretId, fromVersion: version.version, toVersion: currentVersion },
    { enabled: diffOpen && !current }
  );
  const value = loaded ?? "";
  const hiddenValue = hidden || loaded === HIDDEN_VALUE;
  const canRestore =
    canRead &&
    !editBlock &&
    !managed &&
    !current &&
    !version.redacted &&
    !hiddenValue &&
    !retrying &&
    !valuePending &&
    !valueError &&
    loaded !== undefined;
  useEffect(() => {
    if (!copyRequested.current || loaded === undefined) return;
    copyRequested.current = false;
    if (loaded !== HIDDEN_VALUE) onCopy(loaded);
  }, [loaded]);
  return (
    <li className={styles.version} data-last={last || undefined}>
      <span className={styles.versionDot} data-current={current || undefined} aria-hidden />
      <div className={styles.versionBody}>
        <div className={styles.versionHead}>
          <span className={styles.versionMeta}>
            <span className={styles.versionNumber} data-current={current || undefined}>
              {`v${version.version}`}
            </span>
            {current && <Badge tone="info">Current</Badge>}
            {version.redacted && (
              <Badge tone="outline">
                <Icon icon={EyeOffIcon} />
                Redacted
              </Badge>
            )}
            <span className={styles.versionTime}>
              <Icon name="clock" size="var(--cipher-size-icon-caption)" />
              {format(new Date(version.createdAt), "MMM d, yyyy, h:mm a")}
            </span>
          </span>
          {canRead && (
            <span className={styles.versionActions}>
              {!version.redacted && !hidden && (
                <>
                  <ActionButton
                    label="Copy value"
                    name="copy"
                    onClick={() => {
                      if (loaded !== undefined) {
                        if (loaded !== HIDDEN_VALUE) onCopy(loaded);
                        return;
                      }
                      copyRequested.current = true;
                      setWanted(true);
                    }}
                  />
                  <ActionButton
                    label={visible ? "Hide value" : "Show value"}
                    name="eye"
                    onClick={() => setVisible(!visible)}
                  />
                </>
              )}
              {!current && (
                <ActionButton
                  label={diffOpen ? "Hide diff" : `Compare v${version.version} with v${currentVersion}`}
                  icon={GitCompareArrowsIcon}
                  onClick={() => {
                    setDiffOpen((prev) => {
                      if (prev) setDiffValuesVisible(false);
                      return !prev;
                    });
                  }}
                />
              )}
              {!managed && !hidden && !current && (
                <ActionButton
                  label={t("ce.secretVersioning.restoreButton", { defaultValue: "Restore version" })}
                  icon={RotateCcwIcon}
                  disabledReason={editBlock}
                  onClick={() => {
                    restoreSubmitted.current = false;
                    setConfirm("restore");
                  }}
                />
              )}
              {!managed && !version.redacted && !current && (
                <ActionButton
                  label="Redact secret value"
                  name="trash"
                  disabledReason={editBlock}
                  onClick={() => setConfirm("redact")}
                />
              )}
            </span>
          )}
        </div>
        {version.redacted ? (
          <div className={styles.versionValue} data-redacted>
            <span aria-hidden>xxxxxxxxxxxxxxxxxxxx</span>
            <span className="sr-only">Redacted value</span>
          </div>
        ) : (
          <Tooltip content={canRead && !hiddenValue ? undefined : "Access denied"}>
            <div className={styles.versionValue}>
              {visible && !hiddenValue && (value || <span className={styles.muted}>EMPTY</span>)}
              {(!visible || hiddenValue) && mask}
            </div>
          </Tooltip>
        )}
        {diffOpen && !current && (
          <Stack gap={8} data-testid={`secret-version-diff-${version.version}`}>
            <div className={styles.versionHead}>
              <span className={styles.versionMeta}>
                <span>{`Diff v${version.version} -> v${currentVersion}`}</span>
                {versionDiff?.valueChanged && (
                  <Badge tone="info">
                    {t("ce.secretVersioning.valueChanged", { defaultValue: "Value Changed" })}
                  </Badge>
                )}
                {versionDiff?.commentChanged && (
                  <Badge tone="outline">
                    {t("ce.secretVersioning.commentChanged", { defaultValue: "Comment Changed" })}
                  </Badge>
                )}
                {versionDiff?.tagsChanged && (
                  <Badge tone="outline">
                    {t("ce.secretVersioning.tagsChanged", { defaultValue: "Tags Changed" })}
                  </Badge>
                )}
              </span>
              {versionDiff &&
                !(versionDiff.from.secretValueHidden && versionDiff.to.secretValueHidden) && (
                  <ActionButton
                    label={
                      diffValuesVisible
                        ? t("ce.secretVersioning.hideDiffValues", {
                            defaultValue: "Hide diff values"
                          })
                        : t("ce.secretVersioning.showDiffValues", {
                            defaultValue: "Show diff values"
                          })
                    }
                    name="eye"
                    onClick={() => setDiffValuesVisible((prev) => !prev)}
                  />
                )}
            </div>
            {diffPending && <Skeleton height={44} />}
            {!diffPending && versionDiff && (
              <Stack gap={4}>
                <div className={styles.versionValue}>
                  {`- v${versionDiff.fromVersion}: ${formatDiffValue(versionDiff.from, diffValuesVisible)}`}
                </div>
                <div className={styles.versionValue}>
                  {`+ v${versionDiff.toVersion}: ${formatDiffValue(versionDiff.to, diffValuesVisible)}`}
                </div>
                {versionDiff.commentChanged && (
                  <div className={styles.muted}>
                    {`Comment: "${versionDiff.from.comment}" -> "${versionDiff.to.comment}"`}
                  </div>
                )}
                {versionDiff.addedTags.length > 0 && (
                  <div data-testid="v4-secret-diff-added-tags">
                    {t("ce.secretVersioning.addedTags", { defaultValue: "Added tags:" })}{" "}
                    {versionDiff.addedTags.map((tag) => `+${tag}`).join(", ")}
                  </div>
                )}
                {versionDiff.removedTags.length > 0 && (
                  <div data-testid="v4-secret-diff-removed-tags">
                    {t("ce.secretVersioning.removedTags", { defaultValue: "Removed tags:" })}{" "}
                    {versionDiff.removedTags.map((tag) => `-${tag}`).join(", ")}
                  </div>
                )}
              </Stack>
            )}
          </Stack>
        )}
        <span className={styles.versionActor}>
          <Icon
            name={version.actorType === "user" ? "user" : undefined}
            icon={actorIcons[version.actorType]}
            size="var(--cipher-size-icon-caption)"
          />
          {`${version.version === 1 ? "Created" : "Modified"} by ${actorName(version)}`}
        </span>
      </div>
      <AlertDialog
        open={confirm !== undefined}
        onOpenChange={(open) => {
          if (!open) setConfirm(undefined);
        }}
      >
        <AlertDialogContent
          tone={confirm === "redact" ? "danger" : undefined}
          icon={confirm === "redact" ? "trash" : "history"}
        >
          <AlertDialogHeader>
            <AlertDialogTitle>
              {confirm === "redact" ? "Redact secret version" : "Restore secret version"}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {(() => {
                if (confirm === "redact") {
                  return `Permanently removes the value of version ${version.version}.`;
                }
                if (version.redacted) {
                  return t("ce.secretVersioning.restoreRedactedWarning", {
                    defaultValue:
                      "This version is redacted. Restoring it will overwrite the current value with an empty string."
                  });
                }
                return `Overwrites the current value with version ${version.version}.`;
              })()}
            </AlertDialogDescription>
          </AlertDialogHeader>
          {confirm === "restore" && valuePending && <Spinner label="Loading version value" />}
          {confirm === "restore" && Boolean(valueError) && (
            <Alert
              tone="bad"
              title="Could not load this version"
              actions={
                <Button
                  variant="outline"
                  size="sm"
                  icon="sync"
                  disabledReason={retrying ? "Wait for the retry to finish" : undefined}
                  onClick={async () => {
                    setRetrying(true);
                    try {
                      await refetch();
                    } finally {
                      setRetrying(false);
                    }
                  }}
                >
                  Retry
                </Button>
              }
            />
          )}
          {confirm === "restore" && hiddenValue && (
            <Alert tone="bad" title="You don't have access to this version's value" />
          )}
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant={confirm === "redact" ? "destructive" : "default"}
              disabled={confirm === "restore" && !version.redacted && !canRestore}
              onClick={(event) => {
                if (confirm === "redact") {
                  onRedact();
                  return;
                }
                if (
                  confirm !== "restore" ||
                  (!version.redacted && (!canRestore || loaded === undefined)) ||
                  restoreSubmitted.current
                ) {
                  event.preventDefault();
                  return;
                }
                restoreSubmitted.current = true;
                onRestore(version.redacted ? "" : (loaded ?? ""));
              }}
            >
              {confirm === "redact" ? "Redact" : "Restore"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </li>
  );
}

export function VersionHistorySheet({
  open,
  secret,
  environmentLabel,
  canRead,
  editBlock,
  onOpenChange,
  onCopy,
  onRestore,
  onRedact
}: {
  open: boolean;
  secret: Secret;
  environmentLabel: string;
  canRead: boolean;
  editBlock?: string;
  onOpenChange: (open: boolean) => void;
  onCopy: (value: string) => void;
  onRestore: (version: SecretVersion, value: string) => void;
  onRedact: (version: SecretVersion) => void;
}) {
  const { data, isPending } = useV4Adapter("secrets").useSecretVersions({
    secretId: open ? secret.id : "",
    limit: 50,
    offset: 0
  });
  const versions: SecretVersion[] = (data ?? []).map((entry) => {
    const actorType = entry.actor?.actorType;
    return {
      id: entry.id,
      version: entry.version,
      value: "",
      createdAt: entry.createdAt,
      actor: entry.actor?.name ?? "Unknown actor",
      actorType: actorType === "identity" || actorType === "platform" ? actorType : "user",
      redacted: entry.isRedacted,
      secretValueHidden: entry.secretValueHidden
    };
  });
  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent size="md" onOpenAutoFocus={(event) => event.preventDefault()}>
        <SheetHeader>
          <SheetTitle>Version history</SheetTitle>
        </SheetHeader>
        <SheetSubheader className={styles.subject}>
          <span className={styles.subjectName} data-mono>
            {secret.name}
          </span>
          <Badge tone="outline">{environmentLabel}</Badge>
        </SheetSubheader>
        <SheetBody>
          {open && isPending && (
            <Stack gap={24} role="status" aria-label="Loading versions">
              {[0, 1, 2].map((index) => (
                <Stack key={index} gap={8}>
                  <Skeleton width={160} height={16} />
                  <Skeleton height={36} />
                  <Skeleton width={120} />
                </Stack>
              ))}
            </Stack>
          )}
          <ol className={styles.timeline}>
            {versions.map((version, index) => (
              <VersionItem
                key={`${secret.id}:${version.id}:${version.version}`}
                secretId={secret.id}
                version={version}
                current={index === 0}
                currentVersion={versions[0]?.version ?? version.version}
                last={index === versions.length - 1}
                canRead={canRead}
                editBlock={editBlock}
                managed={Boolean(secret.managedBy || secret.honeyToken)}
                onCopy={onCopy}
                onRestore={(value) => onRestore(version, value)}
                onRedact={() => onRedact(version)}
              />
            ))}
          </ol>
        </SheetBody>
      </SheetContent>
    </Sheet>
  );
}
