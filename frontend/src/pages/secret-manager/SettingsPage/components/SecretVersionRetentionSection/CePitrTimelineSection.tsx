import { useState } from "react";
import { useTranslation } from "react-i18next";

import { createNotification } from "@app/components/notifications";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Input
} from "@app/components/v3";
import { useProject } from "@app/context";
import type { Project } from "@app/hooks/api/projects/types";
import {
  TCePitrCommit,
  useCePitrAuthors,
  useCePitrCommitDetail,
  useCePitrCommits,
  useRollbackCePitrCommit
} from "@app/hooks/api/secretPitrCe";

const authorLabel = (commit: TCePitrCommit) =>
  commit.actorMetadata?.name || commit.actorMetadata?.email || commit.actorType;

const changeTotal = (commit: TCePitrCommit) =>
  commit.changeCounts.reduce((sum, count) => sum + count.totalCount, 0);

const categoryTotals = (commit: TCePitrCommit) => ({
  secrets: commit.changeCounts.reduce((sum, count) => sum + count.secretCount, 0),
  folders: commit.changeCounts.reduce((sum, count) => sum + count.folderCount, 0)
});

const CePitrTimelineInner = ({ project }: { project: Project }) => {
  const { t } = useTranslation();
  const projectId = project.id;
  const environments = project.environments ?? [];
  const [envSlug, setEnvSlug] = useState(environments[0]?.slug ?? "dev");
  const [secretPath, setSecretPath] = useState("/");
  const [selectedCommitId, setSelectedCommitId] = useState<string | null>(null);
  const [scope, setScope] = useState<"folder" | "environment_recursive">("folder");
  const [search, setSearch] = useState("");
  const [authorKey, setAuthorKey] = useState("");
  const [sort, setSort] = useState<"asc" | "desc">("desc");

  const activeEnv = envSlug || environments[0]?.slug || "dev";
  const { data: authors } = useCePitrAuthors(projectId, activeEnv, secretPath);
  const [authorType, authorId] = authorKey ? authorKey.split("|") : [undefined, undefined];
  const { data: listData } = useCePitrCommits(projectId, activeEnv, secretPath, {
    search: search.trim() || undefined,
    sort,
    authorId,
    authorType
  });
  const { data: detailData } = useCePitrCommitDetail(projectId, selectedCommitId);
  const rollback = useRollbackCePitrCommit(projectId, activeEnv, secretPath);

  const commits = listData?.commits ?? [];

  return (
    <Card className="mb-6" data-testid="ce-pitr-timeline-section">
      <CardHeader>
        <CardTitle>
          {t("ce.secretVersioning.pitr.title", {
            defaultValue: "Point-in-Time Recovery (CE PITR Timeline)"
          })}
        </CardTitle>
        <CardDescription>
          {t("ce.secretVersioning.pitr.description", {
            defaultValue:
              "Inspect immutable folder/environment commit snapshots and atomically roll back secrets to any point in time."
          })}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="PITR Environment"
            className="rounded-md border border-border bg-mineshaft-800 px-2 py-1.5 text-sm"
            value={activeEnv}
            onChange={(e) => {
              setEnvSlug(e.target.value);
              setSelectedCommitId(null);
            }}
            data-testid="ce-pitr-env-select"
          >
            {environments.map((env) => (
              <option key={env.slug} value={env.slug}>
                {env.name} ({env.slug})
              </option>
            ))}
          </select>
          <Input
            placeholder="/secret-path"
            value={secretPath}
            onChange={(e) => setSecretPath(e.target.value)}
            className="w-48"
            data-testid="ce-pitr-path-input"
          />
          <select
            aria-label="Rollback Scope"
            className="rounded-md border border-border bg-mineshaft-800 px-2 py-1.5 text-sm"
            value={scope}
            onChange={(e) => setScope(e.target.value as "folder" | "environment_recursive")}
            data-testid="ce-pitr-scope-select"
          >
            <option value="folder">Folder Only</option>
            <option value="environment_recursive">Environment (Recursive)</option>
          </select>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Input
            placeholder={t("ce.secretVersioning.pitr.searchPlaceholder", {
              defaultValue: "Search message, hash, author or secret key"
            })}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-72"
            data-testid="ce-pitr-search-input"
          />
          <select
            aria-label="Author"
            className="rounded-md border border-border bg-mineshaft-800 px-2 py-1.5 text-sm"
            value={authorKey}
            onChange={(e) => setAuthorKey(e.target.value)}
            data-testid="ce-pitr-author-select"
          >
            <option value="">
              {t("ce.secretVersioning.pitr.authorFilter", { defaultValue: "All authors" })}
            </option>
            {(authors ?? [])
              .filter((author) => author.actorId)
              .map((author) => (
                <option key={`${author.actorType}|${author.actorId}`} value={`${author.actorType}|${author.actorId}`}>
                  {author.name || author.actorId} ({author.actorType})
                </option>
              ))}
          </select>
          <select
            aria-label="Sort"
            className="rounded-md border border-border bg-mineshaft-800 px-2 py-1.5 text-sm"
            value={sort}
            onChange={(e) => setSort(e.target.value as "asc" | "desc")}
            data-testid="ce-pitr-sort-select"
          >
            <option value="desc">Newest first</option>
            <option value="asc">Oldest first</option>
          </select>
        </div>

        <div className="flex flex-col gap-1.5" data-testid="ce-pitr-commits-list">
          {commits.length === 0 && (
            <div className="text-xs text-muted">
              {t("ce.secretVersioning.pitr.timelineEmpty", {
                defaultValue: "No PITR commits recorded yet for this environment and path."
              })}
            </div>
          )}
          {commits.map((c) => (
            <div
              key={c.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded border border-border px-3 py-2 text-xs"
            >
              <div className="flex items-center gap-2">
                <Badge variant="neutral">#{c.commitId}</Badge>
                <span className="font-medium">{c.message || "Secret snapshot commit"}</span>
                <Badge variant="info">{changeTotal(c)} change(s)</Badge>
                {categoryTotals(c).secrets > 0 && (
                  <Badge variant="neutral">
                    {t("ce.secretVersioning.pitr.secretChanges", {
                      defaultValue: "{{count}} secret",
                      count: categoryTotals(c).secrets
                    })}
                  </Badge>
                )}
                {categoryTotals(c).folders > 0 && (
                  <Badge variant="neutral">
                    {t("ce.secretVersioning.pitr.folderChanges", {
                      defaultValue: "{{count}} folder",
                      count: categoryTotals(c).folders
                    })}
                  </Badge>
                )}
                <span className="text-muted">{authorLabel(c)}</span>
                <span className="text-muted">{new Date(c.createdAt).toLocaleString()}</span>
              </div>
              <div className="flex items-center gap-1.5">
                <Button
                  type="button"
                  size="xs"
                  variant="outline"
                  onClick={() => setSelectedCommitId(c.id)}
                >
                  {t("ce.secretVersioning.pitr.commitDetail", { defaultValue: "Inspect" })}
                </Button>
                <Button
                  type="button"
                  size="xs"
                  variant="outline"
                  isPending={rollback.isPending}
                  onClick={async () => {
                    const res = await rollback.mutateAsync({
                      commitId: c.id,
                      mode: "revert_commit"
                    });
                    createNotification({
                      type: "success",
                      text: t("ce.secretVersioning.pitr.revertSuccess", {
                        count: res.restoredCount,
                        defaultValue: `Reverted ${res.restoredCount} change(s) from commit #${c.commitId}.`
                      })
                    });
                  }}
                >
                  {t("ce.secretVersioning.pitr.revertButton", { defaultValue: "Revert" })}
                </Button>
                <Button
                  type="button"
                  size="xs"
                  variant="project"
                  isPending={rollback.isPending}
                  onClick={async () => {
                    const res = await rollback.mutateAsync({
                      commitId: c.id,
                      mode: "to_commit",
                      scope
                    });
                    createNotification({
                      type: "success",
                      text: t("ce.secretVersioning.pitr.restoreSuccess", {
                        count: res.restoredCount,
                        defaultValue: `Rolled back ${res.restoredCount} change(s) to commit #${c.commitId}.`
                      })
                    });
                  }}
                >
                  {t("ce.secretVersioning.pitr.restoreButton", { defaultValue: "Roll back" })}
                </Button>
              </div>
            </div>
          ))}
        </div>

        {detailData && (
          <div className="rounded border border-border bg-mineshaft-900 p-3 text-xs">
            <div className="mb-1.5 font-medium">
              Commit #{detailData.commitId} Changes ({detailData.changes.length})
            </div>
            {detailData.changes.map((ch) => (
              <div key={ch.id} className="flex items-center gap-2 py-0.5 font-mono">
                <Badge variant="neutral">{ch.changeType}</Badge>
                <span className="text-muted">
                  {ch.folderVersionId && !ch.secretVersionId ? "folder" : "secret"}
                </span>
                {ch.isUpdate && <Badge variant="info">update</Badge>}
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
};

const CePitrTimelineFromContext = () => {
  const { currentProject } = useProject();
  if (!currentProject) return null;
  return <CePitrTimelineInner project={currentProject} />;
};

export const CePitrTimelineSection = ({ projectOverride }: { projectOverride?: Project } = {}) => {
  if (projectOverride) {
    return <CePitrTimelineInner project={projectOverride} />;
  }
  return <CePitrTimelineFromContext />;
};
