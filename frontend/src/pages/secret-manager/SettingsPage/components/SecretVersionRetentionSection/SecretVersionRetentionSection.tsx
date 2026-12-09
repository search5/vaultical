import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";

import { createNotification } from "@app/components/notifications";
import { ProjectPermissionCan } from "@app/components/permissions";
import {
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Field,
  FieldLabel,
  Input
} from "@app/components/v3";
import { ProjectPermissionActions, ProjectPermissionSub, useProject } from "@app/context";
import {
  useGetSecretVersionRetentionPolicy,
  useUpsertSecretVersionRetentionPolicy
} from "@app/hooks/api";

export const SecretVersionRetentionSection = () => {
  const { t } = useTranslation();
  const { projectId } = useProject();
  const { data: policy, isPending } = useGetSecretVersionRetentionPolicy(projectId);
  const { mutateAsync: upsertPolicy, isPending: isSaving } =
    useUpsertSecretVersionRetentionPolicy();

  const [maxVersionsInput, setMaxVersionsInput] = useState("");
  const [retentionDaysInput, setRetentionDaysInput] = useState("");
  const [maxPitrCommitsInput, setMaxPitrCommitsInput] = useState("");
  const [pitrRetentionDaysInput, setPitrRetentionDaysInput] = useState("");

  useEffect(() => {
    if (!policy) return;
    setMaxVersionsInput(policy.maxVersions === null ? "" : String(policy.maxVersions));
    setRetentionDaysInput(policy.retentionDays === null ? "" : String(policy.retentionDays));
    setMaxPitrCommitsInput(
      policy.maxPitrCommits === null || policy.maxPitrCommits === undefined
        ? ""
        : String(policy.maxPitrCommits)
    );
    setPitrRetentionDaysInput(
      policy.pitrRetentionDays === null || policy.pitrRetentionDays === undefined
        ? ""
        : String(policy.pitrRetentionDays)
    );
  }, [policy]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const maxVersions = maxVersionsInput.trim() === "" ? null : Number(maxVersionsInput.trim());
    const retentionDays =
      retentionDaysInput.trim() === "" ? null : Number(retentionDaysInput.trim());
    const maxPitrCommits =
      maxPitrCommitsInput.trim() === "" ? null : Number(maxPitrCommitsInput.trim());
    const pitrRetentionDays =
      pitrRetentionDaysInput.trim() === "" ? null : Number(pitrRetentionDaysInput.trim());

    if (
      maxVersions !== null &&
      (!Number.isInteger(maxVersions) || maxVersions < 1 || maxVersions > 1000)
    ) {
      createNotification({
        type: "error",
        text: t("ce.secretVersionRetention.invalidMaxVersions", {
          defaultValue: "Max versions must be an integer between 1 and 1000, or blank for unlimited."
        })
      });
      return;
    }

    if (
      retentionDays !== null &&
      (!Number.isInteger(retentionDays) || retentionDays < 1 || retentionDays > 3650)
    ) {
      createNotification({
        type: "error",
        text: t("ce.secretVersionRetention.invalidRetentionDays", {
          defaultValue: "Retention days must be an integer between 1 and 3650, or blank for unlimited."
        })
      });
      return;
    }

    if (
      maxPitrCommits !== null &&
      (!Number.isInteger(maxPitrCommits) || maxPitrCommits < 1 || maxPitrCommits > 1000)
    ) {
      createNotification({
        type: "error",
        text: t("ce.secretVersionRetention.invalidMaxPitrCommits", {
          defaultValue:
            "Max PITR commits must be an integer between 1 and 1000, or blank for unlimited."
        })
      });
      return;
    }

    if (
      pitrRetentionDays !== null &&
      (!Number.isInteger(pitrRetentionDays) || pitrRetentionDays < 1 || pitrRetentionDays > 3650)
    ) {
      createNotification({
        type: "error",
        text: t("ce.secretVersionRetention.invalidPitrRetentionDays", {
          defaultValue:
            "PITR retention days must be an integer between 1 and 3650, or blank for unlimited."
        })
      });
      return;
    }

    await upsertPolicy({
      projectId,
      maxVersions,
      retentionDays,
      maxPitrCommits,
      pitrRetentionDays
    });
    createNotification({
      type: "success",
      text: t("ce.secretVersionRetention.updated", {
        defaultValue: "Secret version retention policy updated."
      })
    });
  };

  return (
    <Card className="mb-6" data-testid="secret-version-retention-section">
      <CardHeader>
        <CardTitle>
          {t("ce.secretVersionRetention.title", {
            defaultValue: "Secret Version Retention Policy (CE)"
          })}
        </CardTitle>
        <CardDescription>
          {t("ce.secretVersionRetention.description", {
            defaultValue:
              "Configure how many historical versions and how many days to keep per secret. Leave blank for unlimited retention. The current latest version is always preserved."
          })}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <ProjectPermissionCan
          I={ProjectPermissionActions.Edit}
          a={ProjectPermissionSub.Settings}
        >
          {(isAllowed) => (
            <form onSubmit={handleSubmit} className="max-w-md space-y-4">
              <Field>
                <FieldLabel htmlFor="ce-max-versions">
                  {t("ce.secretVersionRetention.maxVersionsLabel", {
                    defaultValue: "Max Versions per Secret (1-1000)"
                  })}
                </FieldLabel>
                <Input
                  id="ce-max-versions"
                  type="number"
                  min={1}
                  max={1000}
                  placeholder={t("ce.secretVersionRetention.unlimitedPlaceholder", {
                    defaultValue: "Unlimited"
                  })}
                  value={maxVersionsInput}
                  onChange={(e) => setMaxVersionsInput(e.target.value)}
                  disabled={!isAllowed || isPending}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="ce-retention-days">
                  {t("ce.secretVersionRetention.retentionDaysLabel", {
                    defaultValue: "Retention Days (1-3650)"
                  })}
                </FieldLabel>
                <Input
                  id="ce-retention-days"
                  type="number"
                  min={1}
                  max={3650}
                  placeholder={t("ce.secretVersionRetention.unlimitedPlaceholder", {
                    defaultValue: "Unlimited"
                  })}
                  value={retentionDaysInput}
                  onChange={(e) => setRetentionDaysInput(e.target.value)}
                  disabled={!isAllowed || isPending}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="ce-max-pitr-commits">
                  {t("ce.secretVersionRetention.maxPitrCommitsLabel", {
                    defaultValue: "Max PITR Commits per Folder (1-1000)"
                  })}
                </FieldLabel>
                <Input
                  id="ce-max-pitr-commits"
                  type="number"
                  min={1}
                  max={1000}
                  placeholder={t("ce.secretVersionRetention.unlimitedPlaceholder", {
                    defaultValue: "Unlimited"
                  })}
                  value={maxPitrCommitsInput}
                  onChange={(e) => setMaxPitrCommitsInput(e.target.value)}
                  disabled={!isAllowed || isPending}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="ce-pitr-retention-days">
                  {t("ce.secretVersionRetention.pitrRetentionDaysLabel", {
                    defaultValue: "PITR Retention Days (1-3650)"
                  })}
                </FieldLabel>
                <Input
                  id="ce-pitr-retention-days"
                  type="number"
                  min={1}
                  max={3650}
                  placeholder={t("ce.secretVersionRetention.unlimitedPlaceholder", {
                    defaultValue: "Unlimited"
                  })}
                  value={pitrRetentionDaysInput}
                  onChange={(e) => setPitrRetentionDaysInput(e.target.value)}
                  disabled={!isAllowed || isPending}
                />
              </Field>
              <Button type="submit" isPending={isSaving} isDisabled={!isAllowed || isPending}>
                {t("ce.secretVersionRetention.saveButton", {
                  defaultValue: "Save Retention Policy"
                })}
              </Button>
            </form>
          )}
        </ProjectPermissionCan>
      </CardContent>
    </Card>
  );
};
