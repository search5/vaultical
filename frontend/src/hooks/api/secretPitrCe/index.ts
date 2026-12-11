import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { apiRequest } from "@app/config/request";

export type TCePitrChangeCount = {
  changeType: string;
  isUpdate: boolean;
  secretCount: number;
  folderCount: number;
  totalCount: number;
};

export type TCePitrCommit = {
  id: string;
  commitId: number | string;
  actorType: string;
  actorMetadata?: { id?: string; name?: string; email?: string } | null;
  message?: string | null;
  folderId: string;
  envId: string;
  createdAt: string;
  changeCounts: TCePitrChangeCount[];
};

export type TCePitrCommitChange = {
  id: string;
  changeType: string;
  isUpdate: boolean;
  secretVersionId?: string | null;
  folderVersionId?: string | null;
};

export type TCePitrAuthor = {
  actorId?: string | null;
  actorType: string;
  name?: string | null;
};

export type TCePitrListParams = {
  search?: string;
  sort?: "asc" | "desc";
  authorId?: string;
  authorType?: string;
  limit?: number;
  offset?: number;
};

export const cePitrKeys = {
  commits: (projectId: string, envSlug: string, secretPath: string, params: TCePitrListParams = {}) =>
    ["ce-pitr", projectId, envSlug, secretPath, params] as const,
  commitsRoot: (projectId: string, envSlug: string, secretPath: string) =>
    ["ce-pitr", projectId, envSlug, secretPath] as const,
  authors: (projectId: string, envSlug: string, secretPath: string) =>
    ["ce-pitr-authors", projectId, envSlug, secretPath] as const,
  detail: (projectId: string, commitId: string) => ["ce-pitr-detail", projectId, commitId] as const
};

export const useCePitrCommits = (
  projectId: string,
  envSlug: string,
  secretPath = "/",
  params: TCePitrListParams = {},
  enabled = true
) =>
  useQuery({
    queryKey: cePitrKeys.commits(projectId, envSlug, secretPath, params),
    enabled: Boolean(projectId && envSlug && enabled),
    queryFn: async () => {
      const { data } = await apiRequest.get<{
        commits: TCePitrCommit[];
        total: number;
        hasMore: boolean;
      }>(`/api/v1/ce/projects/${projectId}/pitr/commits`, {
        params: { envSlug, secretPath, ...params }
      });
      return data;
    }
  });

export const useCePitrAuthors = (
  projectId: string,
  envSlug: string,
  secretPath = "/",
  enabled = true
) =>
  useQuery({
    queryKey: cePitrKeys.authors(projectId, envSlug, secretPath),
    enabled: Boolean(projectId && envSlug && enabled),
    queryFn: async () => {
      const { data } = await apiRequest.get<TCePitrAuthor[]>(
        `/api/v1/ce/projects/${projectId}/pitr/authors`,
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
      const { data } = await apiRequest.get<
        Omit<TCePitrCommit, "changeCounts"> & {
          changes: TCePitrCommitChange[];
          isLatest: boolean;
        }
      >(`/api/v1/ce/projects/${projectId}/pitr/commits/${commitId}`);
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
      message?: string;
    }) => {
      const { data } = await apiRequest.post<{
        restoredCount: number;
        envSlug: string;
        secretPath: string;
        scope: "folder" | "environment_recursive";
        mode: "to_commit" | "revert_commit";
      }>(`/api/v1/ce/projects/${projectId}/pitr/commits/${payload.commitId}/rollback`, {
        mode: payload.mode ?? "to_commit",
        scope: payload.scope ?? "folder",
        message: payload.message
      });
      return data;
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: cePitrKeys.commitsRoot(projectId, envSlug, secretPath) });
    }
  });
};
