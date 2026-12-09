import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { apiRequest } from "@app/config/request";

export type TCePitrCommit = {
  id: string;
  projectId: string;
  envSlug: string;
  folderId: string;
  secretPath: string;
  commitNumber: number;
  actorType: string;
  actorId: string;
  message: string;
  changesCount: number;
  createdAt: string;
};

export type TCePitrCommitChange = {
  id: string;
  secretKey: string;
  changeType: string;
  comment: string;
  tags: string[];
  isRedacted: boolean;
  createdAt: string;
};

export const cePitrKeys = {
  commits: (projectId: string, envSlug: string, secretPath: string) =>
    ["ce-pitr", projectId, envSlug, secretPath] as const,
  detail: (projectId: string, commitId: string) => ["ce-pitr-detail", projectId, commitId] as const
};

export const useCePitrCommits = (
  projectId: string,
  envSlug: string,
  secretPath = "/",
  enabled = true
) =>
  useQuery({
    queryKey: cePitrKeys.commits(projectId, envSlug, secretPath),
    enabled: Boolean(projectId && envSlug && enabled),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ commits: TCePitrCommit[]; totalCount: number }>(
        `/api/v1/ce/projects/${projectId}/pitr/commits`,
        { params: { envSlug, secretPath } }
      );
      return data;
    }
  });

export const useCePitrCommitDetail = (projectId: string, commitId: string | null) =>
  useQuery({
    queryKey: cePitrKeys.detail(projectId, commitId ?? ""),
    enabled: Boolean(projectId && commitId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{
        commit: TCePitrCommit;
        changes: TCePitrCommitChange[];
      }>(`/api/v1/ce/projects/${projectId}/pitr/commits/${commitId}`);
      return data;
    }
  });

export const useRollbackCePitrCommit = (projectId: string, envSlug: string, secretPath = "/") => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: {
      commitId: string;
      mode?: "to_commit" | "revert_commit";
      scope?: "folder" | "environment_recursive";
      skipRedacted?: boolean;
      message?: string;
    }) => {
      const { data } = await apiRequest.post<{
        restoredCount: number;
        skippedKeys: string[];
        rollbackCommit: TCePitrCommit | null;
      }>(`/api/v1/ce/projects/${projectId}/pitr/commits/${payload.commitId}/rollback`, {
        mode: payload.mode ?? "to_commit",
        scope: payload.scope ?? "folder",
        skipRedacted: payload.skipRedacted ?? false,
        message: payload.message
      });
      return data;
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: cePitrKeys.commits(projectId, envSlug, secretPath) });
    }
  });
};
