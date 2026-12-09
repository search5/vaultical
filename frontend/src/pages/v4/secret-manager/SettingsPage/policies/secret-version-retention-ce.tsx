import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Field } from "@infisical/cipher/ui/field";
import { Input } from "@infisical/cipher/ui/input";
import { Stack } from "@infisical/cipher/ui/layout";
import { SettingsCard } from "@infisical/cipher/ui/settings-card";

import type { Project } from "@app/hooks/api/projects/types";

import { saved } from "../../../access/toast";
import { useV4Adapter } from "../../../data/adapters";

export const SecretVersionRetentionCeSection = ({
  project,
  lockedReason
}: {
  project: Project;
  lockedReason?: string;
}) => {
  const { t } = useTranslation();
  const secretsAdapter = useV4Adapter("secrets");
  const { data: policy } = secretsAdapter.useSecretVersionRetentionPolicy(project.id);
  const upsertPolicy = secretsAdapter.useUpsertSecretVersionRetentionPolicy();

  const [savedMax, setSavedMax] = useState("");
  const [savedDays, setSavedDays] = useState("");
  const [savedPitrMax, setSavedPitrMax] = useState("");
  const [savedPitrDays, setSavedPitrDays] = useState("");
  const [maxDraft, setMaxDraft] = useState("");
  const [daysDraft, setDaysDraft] = useState("");
  const [pitrMaxDraft, setPitrMaxDraft] = useState("");
  const [pitrDaysDraft, setPitrDaysDraft] = useState("");

  useEffect(() => {
    if (!policy) return;
    const nextMax = policy.maxVersions === null ? "" : String(policy.maxVersions);
    const nextDays = policy.retentionDays === null ? "" : String(policy.retentionDays);
    const nextPitrMax =
      policy.maxPitrCommits === null || policy.maxPitrCommits === undefined
        ? ""
        : String(policy.maxPitrCommits);
    const nextPitrDays =
      policy.pitrRetentionDays === null || policy.pitrRetentionDays === undefined
        ? ""
        : String(policy.pitrRetentionDays);
    setSavedMax(nextMax);
    setSavedDays(nextDays);
    setSavedPitrMax(nextPitrMax);
    setSavedPitrDays(nextPitrDays);
    setMaxDraft(nextMax);
    setDaysDraft(nextDays);
    setPitrMaxDraft(nextPitrMax);
    setPitrDaysDraft(nextPitrDays);
  }, [policy]);

  const dirty =
    maxDraft !== savedMax ||
    daysDraft !== savedDays ||
    pitrMaxDraft !== savedPitrMax ||
    pitrDaysDraft !== savedPitrDays;

  return (
    <SettingsCard
      title={t("ce.secretVersionRetention.v4Title", {
        defaultValue: "Secret version retention policy (CE)"
      })}
      description={t("ce.secretVersionRetention.v4Description", {
        defaultValue:
          "Configure max versions and retention days per secret. Leave blank for unlimited. The latest version is always preserved."
      })}
      dirty={dirty}
      locked={lockedReason}
      onDiscard={() => {
        setMaxDraft(savedMax);
        setDaysDraft(savedDays);
        setPitrMaxDraft(savedPitrMax);
        setPitrDaysDraft(savedPitrDays);
      }}
      onSave={async () => {
        const maxVersions = maxDraft.trim() === "" ? null : Number(maxDraft.trim());
        const retentionDays = daysDraft.trim() === "" ? null : Number(daysDraft.trim());
        const maxPitrCommits = pitrMaxDraft.trim() === "" ? null : Number(pitrMaxDraft.trim());
        const pitrRetentionDays =
          pitrDaysDraft.trim() === "" ? null : Number(pitrDaysDraft.trim());
        if (
          maxVersions !== null &&
          (!Number.isInteger(maxVersions) || maxVersions < 1 || maxVersions > 1000)
        ) {
          throw new Error(
            t("ce.secretVersionRetention.v4InvalidMaxVersions", {
              defaultValue: "Max versions must be an integer between 1 and 1000, or blank."
            })
          );
        }
        if (
          retentionDays !== null &&
          (!Number.isInteger(retentionDays) || retentionDays < 1 || retentionDays > 3650)
        ) {
          throw new Error(
            t("ce.secretVersionRetention.v4InvalidRetentionDays", {
              defaultValue: "Retention days must be an integer between 1 and 3650, or blank."
            })
          );
        }
        if (
          maxPitrCommits !== null &&
          (!Number.isInteger(maxPitrCommits) || maxPitrCommits < 1 || maxPitrCommits > 1000)
        ) {
          throw new Error(
            t("ce.secretVersionRetention.invalidMaxPitrCommits", {
              defaultValue:
                "Max PITR commits must be an integer between 1 and 1000, or blank for unlimited."
            })
          );
        }
        if (
          pitrRetentionDays !== null &&
          (!Number.isInteger(pitrRetentionDays) ||
            pitrRetentionDays < 1 ||
            pitrRetentionDays > 3650)
        ) {
          throw new Error(
            t("ce.secretVersionRetention.invalidPitrRetentionDays", {
              defaultValue:
                "PITR retention days must be an integer between 1 and 3650, or blank for unlimited."
            })
          );
        }
        await upsertPolicy.mutateAsync({
          projectId: project.id,
          maxVersions,
          retentionDays,
          maxPitrCommits,
          pitrRetentionDays
        });
        setSavedMax(maxDraft.trim());
        setSavedDays(daysDraft.trim());
        setSavedPitrMax(pitrMaxDraft.trim());
        setSavedPitrDays(pitrDaysDraft.trim());
        saved(
          t("ce.secretVersionRetention.v4Updated", {
            defaultValue: "Secret version retention policy updated"
          })
        );
      }}
    >
      <Stack gap={16}>
        <Field
          label={t("ce.secretVersionRetention.v4MaxVersionsLabel", {
            defaultValue: "Max versions per secret"
          })}
          description={t("ce.secretVersionRetention.v4MaxVersionsDescription", {
            defaultValue: "1 to 1000, or blank for unlimited."
          })}
        >
          <Input
            type="number"
            min={1}
            max={1000}
            step={1}
            placeholder={t("ce.secretVersionRetention.unlimitedPlaceholder", {
              defaultValue: "Unlimited"
            })}
            value={maxDraft}
            onChange={(event) => setMaxDraft(event.target.value)}
          />
        </Field>
        <Field
          label={t("ce.secretVersionRetention.v4RetentionDaysLabel", {
            defaultValue: "Retention days"
          })}
          description={t("ce.secretVersionRetention.v4RetentionDaysDescription", {
            defaultValue: "1 to 3650, or blank for unlimited."
          })}
        >
          <Input
            type="number"
            min={1}
            max={3650}
            step={1}
            placeholder={t("ce.secretVersionRetention.unlimitedPlaceholder", {
              defaultValue: "Unlimited"
            })}
            value={daysDraft}
            onChange={(event) => setDaysDraft(event.target.value)}
          />
        </Field>
        <Field
          label={t("ce.secretVersionRetention.maxPitrCommitsLabel", {
            defaultValue: "Max PITR Commits per Folder (1-1000)"
          })}
          description={t("ce.secretVersionRetention.v4MaxVersionsDescription", {
            defaultValue: "1 to 1000, or blank for unlimited."
          })}
        >
          <Input
            type="number"
            min={1}
            max={1000}
            step={1}
            placeholder={t("ce.secretVersionRetention.unlimitedPlaceholder", {
              defaultValue: "Unlimited"
            })}
            value={pitrMaxDraft}
            onChange={(event) => setPitrMaxDraft(event.target.value)}
          />
        </Field>
        <Field
          label={t("ce.secretVersionRetention.pitrRetentionDaysLabel", {
            defaultValue: "PITR Retention Days (1-3650)"
          })}
          description={t("ce.secretVersionRetention.v4RetentionDaysDescription", {
            defaultValue: "1 to 3650, or blank for unlimited."
          })}
        >
          <Input
            type="number"
            min={1}
            max={3650}
            step={1}
            placeholder={t("ce.secretVersionRetention.unlimitedPlaceholder", {
              defaultValue: "Unlimited"
            })}
            value={pitrDaysDraft}
            onChange={(event) => setPitrDaysDraft(event.target.value)}
          />
        </Field>
      </Stack>
    </SettingsCard>
  );
};
