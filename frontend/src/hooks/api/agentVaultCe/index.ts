import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { apiRequest } from "@app/config/request";

export type TCeAvAuthType =
  | "api_key_header"
  | "bearer_token"
  | "basic_auth"
  | "query_param"
  | "custom_headers"
  | "oauth2_client_credentials";

export type TCeAvServiceType = "http" | "mcp";

export type TCeAvMcpTransport = "streamable-http" | "sse";

export type TCeAvCredential = {
  id: string;
  projectId: string;
  name: string;
  slug: string;
  authType: TCeAvAuthType;
  baseUrl: string | null;
  allowedHosts: string[];
  allowedMethods: string[];
  allowedPathPatterns: string[];
  allowPrivateNetwork: boolean;
  serviceType: TCeAvServiceType;
  transport: TCeAvMcpTransport | null;
  allowedTools: string[] | null;
  hasCredentials: boolean;
};

export type TCeAvSession = {
  id: string;
  projectId: string;
  name: string;
  tokenPrefix: string;
  bundleIds: string[];
  delegationId: string | null;
  expiresAt: string;
  revokedAt: string | null;
  lastUsedAt: string | null;
};

export type TCeAvAccessBundle = {
  id: string;
  projectId: string;
  name: string;
  description: string | null;
  rules: Array<{ credentialId: string; methods?: string[]; pathPatterns?: string[] }>;
};

export type TCeAvDelegation = {
  id: string;
  projectId: string;
  delegateeName: string;
  bundleId: string | null;
  maxCalls: number | null;
  usedCalls: number;
  expiresAt: string;
  revokedAt: string | null;
};

export type TCeAvOAuthConnection = {
  id: string;
  name: string;
  provider: string;
  clientId: string;
  authorizeUrl: string;
  tokenUrl: string;
  scopes: string;
};

export type TCeAvVariable = {
  id: string;
  key: string;
  value: string;
  description: string | null;
};

export type TCeAvProxyCa = {
  id: string;
  commonName: string;
  certificatePem: string;
  expiresAt: string;
};

export type TCeAvSkill = {
  id: string;
  name: string;
  credentialId: string | null;
  method: string;
  pathTemplate: string;
  riskLevel: "low" | "medium" | "high";
  requireApproval: boolean;
};

export type TCeAvHook = {
  id: string;
  name: string;
  stage: "pre" | "post";
  hookType: "pii_redact" | "regex_block" | "webhook" | "approval";
  config: Record<string, unknown>;
  isActive: boolean;
  priority: number;
};

export type TCeAvSessionLog = {
  id: string;
  sessionId: string;
  method: string;
  targetUrl: string;
  statusCode: number | null;
  latencyMs: number;
  decision: "allowed" | "blocked" | "redacted" | "rate_limited";
  hookNotes: string | null;
  createdAt: string;
};

export type TCeAvQuota = {
  id: string;
  scopeType: "project" | "session" | "bundle";
  scopeId: string;
  rpmLimit: number | null;
  dailyRequestLimit: number | null;
  monthlyTokenLimit: number | null;
  monthlyCostCentsLimit: number | null;
};

export type TCeAvUsageSummary = {
  days: number;
  totalRequests: number;
  totalPromptTokens: number;
  totalCompletionTokens: number;
  totalTokens: number;
  estimatedCostUsd: number;
  byModel: Record<string, { requests: number; totalTokens: number; costMicroUsd: number }>;
};

export const ceAvKeys = {
  credentials: (projectId: string) => ["ce-av", projectId, "credentials"] as const,
  sessions: (projectId: string) => ["ce-av", projectId, "sessions"] as const,
  bundles: (projectId: string) => ["ce-av", projectId, "bundles"] as const,
  delegations: (projectId: string) => ["ce-av", projectId, "delegations"] as const,
  oauth: (projectId: string) => ["ce-av", projectId, "oauth"] as const,
  variables: (projectId: string) => ["ce-av", projectId, "variables"] as const,
  proxyCa: (projectId: string) => ["ce-av", projectId, "proxy-ca"] as const,
  skills: (projectId: string) => ["ce-av", projectId, "skills"] as const,
  hooks: (projectId: string) => ["ce-av", projectId, "hooks"] as const,
  logs: (projectId: string) => ["ce-av", projectId, "logs"] as const,
  quotas: (projectId: string) => ["ce-av", projectId, "quotas"] as const,
  usage: (projectId: string) => ["ce-av", projectId, "usage"] as const
};

export const useCeAvCredentials = (projectId: string) =>
  useQuery({
    queryKey: ceAvKeys.credentials(projectId),
    enabled: Boolean(projectId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ credentials: TCeAvCredential[] }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/credentials`
      );
      return data.credentials;
    }
  });

export const useCreateCeAvCredential = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: {
      name: string;
      slug: string;
      authType: TCeAvAuthType;
      payload: Record<string, unknown>;
      baseUrl?: string;
      allowedHosts?: string[];
      allowedMethods?: string[];
      allowedPathPatterns?: string[];
      allowPrivateNetwork?: boolean;
      serviceType?: TCeAvServiceType;
      transport?: TCeAvMcpTransport | null;
      allowedTools?: string[] | null;
    }) => {
      const { data } = await apiRequest.post<{ credential: TCeAvCredential }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/credentials`,
        payload
      );
      return data.credential;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.credentials(projectId) })
  });
};

export const useDeleteCeAvCredential = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => {
      await apiRequest.delete(`/api/v1/ce/agent-vault/projects/${projectId}/credentials/${id}`);
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.credentials(projectId) })
  });
};

export const useUpsertCeAvPersonalValue = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({
      credentialId,
      payload
    }: {
      credentialId: string;
      payload: Record<string, unknown>;
    }) => {
      const { data } = await apiRequest.put<{ personalValue: { id: string } }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/credentials/${credentialId}/personal-value`,
        { payload }
      );
      return data.personalValue;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.credentials(projectId) })
  });
};

export const useCeAvOAuthConnections = (projectId: string) =>
  useQuery({
    queryKey: ceAvKeys.oauth(projectId),
    enabled: Boolean(projectId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ oauthConnections: TCeAvOAuthConnection[] }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/oauth-connections`
      );
      return data.oauthConnections;
    }
  });

export const useCreateCeAvOAuthConnection = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: {
      name: string;
      provider: string;
      clientId: string;
      clientSecret: string;
      authorizeUrl: string;
      tokenUrl: string;
      scopes?: string;
      credentialId?: string | null;
    }) => {
      const { data } = await apiRequest.post<{ oauthConnection: TCeAvOAuthConnection }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/oauth-connections`,
        payload
      );
      return data.oauthConnection;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.oauth(projectId) })
  });
};

export const useDeleteCeAvOAuthConnection = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => {
      await apiRequest.delete(`/api/v1/ce/agent-vault/projects/${projectId}/oauth-connections/${id}`);
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.oauth(projectId) })
  });
};

export const useCeAvSessions = (projectId: string) =>
  useQuery({
    queryKey: ceAvKeys.sessions(projectId),
    enabled: Boolean(projectId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ sessions: TCeAvSession[] }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/sessions`
      );
      return data.sessions;
    }
  });

export const useCreateCeAvSession = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: {
      name?: string;
      bundleIds?: string[];
      delegationId?: string | null;
      ttlMinutes?: number;
    }) => {
      const { data } = await apiRequest.post<{ session: TCeAvSession; token: string }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/sessions`,
        payload
      );
      return data;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.sessions(projectId) })
  });
};

export const useRevokeCeAvSession = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => {
      await apiRequest.delete(`/api/v1/ce/agent-vault/projects/${projectId}/sessions/${id}`);
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.sessions(projectId) })
  });
};

export const useCeAvAccessBundles = (projectId: string) =>
  useQuery({
    queryKey: ceAvKeys.bundles(projectId),
    enabled: Boolean(projectId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ accessBundles: TCeAvAccessBundle[] }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/access-bundles`
      );
      return data.accessBundles;
    }
  });

export const useCreateCeAvAccessBundle = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: {
      name: string;
      description?: string;
      rules: Array<{ credentialId: string; methods?: string[]; pathPatterns?: string[] }>;
    }) => {
      const { data } = await apiRequest.post<{ accessBundle: TCeAvAccessBundle }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/access-bundles`,
        payload
      );
      return data.accessBundle;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.bundles(projectId) })
  });
};

export const useDeleteCeAvAccessBundle = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => {
      await apiRequest.delete(`/api/v1/ce/agent-vault/projects/${projectId}/access-bundles/${id}`);
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.bundles(projectId) })
  });
};

export const useCeAvDelegations = (projectId: string) =>
  useQuery({
    queryKey: ceAvKeys.delegations(projectId),
    enabled: Boolean(projectId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ delegations: TCeAvDelegation[] }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/delegations`
      );
      return data.delegations;
    }
  });

export const useCreateCeAvDelegation = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: {
      delegateeName: string;
      bundleId?: string | null;
      maxCalls?: number | null;
      ttlMinutes?: number;
    }) => {
      const { data } = await apiRequest.post<{ delegation: TCeAvDelegation }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/delegations`,
        payload
      );
      return data.delegation;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.delegations(projectId) })
  });
};

export const useRevokeCeAvDelegation = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => {
      await apiRequest.delete(`/api/v1/ce/agent-vault/projects/${projectId}/delegations/${id}`);
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.delegations(projectId) })
  });
};

export const useCeAvVariables = (projectId: string) =>
  useQuery({
    queryKey: ceAvKeys.variables(projectId),
    enabled: Boolean(projectId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ variables: TCeAvVariable[] }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/variables`
      );
      return data.variables;
    }
  });

export const useUpsertCeAvVariable = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: { key: string; value: string; description?: string }) => {
      const { data } = await apiRequest.put<{ variable: TCeAvVariable }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/variables`,
        payload
      );
      return data.variable;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.variables(projectId) })
  });
};

export const useDeleteCeAvVariable = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => {
      await apiRequest.delete(`/api/v1/ce/agent-vault/projects/${projectId}/variables/${id}`);
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.variables(projectId) })
  });
};

export const useCeAvProxyCa = (projectId: string) =>
  useQuery({
    queryKey: ceAvKeys.proxyCa(projectId),
    enabled: Boolean(projectId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ proxyCa: TCeAvProxyCa | null }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/proxy-ca`
      );
      return data.proxyCa;
    }
  });

export const useGenerateCeAvProxyCa = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (commonName?: string) => {
      const { data } = await apiRequest.post<{ proxyCa: TCeAvProxyCa }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/proxy-ca`,
        { commonName }
      );
      return data.proxyCa;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.proxyCa(projectId) })
  });
};

export const useCeAvSkills = (projectId: string) =>
  useQuery({
    queryKey: ceAvKeys.skills(projectId),
    enabled: Boolean(projectId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ skills: TCeAvSkill[] }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/skills`
      );
      return data.skills;
    }
  });

export const useCreateCeAvSkill = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: {
      name: string;
      credentialId?: string | null;
      method?: string;
      pathTemplate?: string;
      riskLevel?: "low" | "medium" | "high";
      requireApproval?: boolean;
    }) => {
      const { data } = await apiRequest.post<{ skill: TCeAvSkill }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/skills`,
        payload
      );
      return data.skill;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.skills(projectId) })
  });
};

export const useDeleteCeAvSkill = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => {
      await apiRequest.delete(`/api/v1/ce/agent-vault/projects/${projectId}/skills/${id}`);
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.skills(projectId) })
  });
};

export const useCeAvHooks = (projectId: string) =>
  useQuery({
    queryKey: ceAvKeys.hooks(projectId),
    enabled: Boolean(projectId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ hooks: TCeAvHook[] }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/hooks`
      );
      return data.hooks;
    }
  });

export const useCreateCeAvHook = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: {
      name: string;
      stage: "pre" | "post";
      hookType: "pii_redact" | "regex_block" | "webhook" | "approval";
      config?: Record<string, unknown>;
      priority?: number;
    }) => {
      const { data } = await apiRequest.post<{ hook: TCeAvHook }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/hooks`,
        payload
      );
      return data.hook;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.hooks(projectId) })
  });
};

export const useDeleteCeAvHook = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => {
      await apiRequest.delete(`/api/v1/ce/agent-vault/projects/${projectId}/hooks/${id}`);
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.hooks(projectId) })
  });
};

export const useCeAvSessionLogs = (projectId: string) =>
  useQuery({
    queryKey: ceAvKeys.logs(projectId),
    enabled: Boolean(projectId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ logs: TCeAvSessionLog[] }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/session-logs`
      );
      return data.logs;
    }
  });

export const useCeAvQuotas = (projectId: string) =>
  useQuery({
    queryKey: ceAvKeys.quotas(projectId),
    enabled: Boolean(projectId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ quotas: TCeAvQuota[] }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/quotas`
      );
      return data.quotas;
    }
  });

export const useUpsertCeAvQuota = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: {
      scopeType?: "project" | "session" | "bundle";
      scopeId?: string;
      rpmLimit?: number | null;
      dailyRequestLimit?: number | null;
      monthlyTokenLimit?: number | null;
      monthlyCostCentsLimit?: number | null;
    }) => {
      const { data } = await apiRequest.put<{ quota: TCeAvQuota }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/quotas`,
        payload
      );
      return data.quota;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.quotas(projectId) })
  });
};

export const useCeAvUsageSummary = (projectId: string) =>
  useQuery({
    queryKey: ceAvKeys.usage(projectId),
    enabled: Boolean(projectId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ summary: TCeAvUsageSummary }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/usage/summary`
      );
      return data.summary;
    }
  });

export const useUpdateCeAvCredential = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({ id, ...body }: { id: string } & Record<string, unknown>) => {
      const { data } = await apiRequest.patch<{ credential: TCeAvCredential }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/credentials/${id}`,
        body
      );
      return data.credential;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.credentials(projectId) })
  });
};

export const useDeleteCeAvPersonalValue = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (credentialId: string) => {
      await apiRequest.delete(
        `/api/v1/ce/agent-vault/projects/${projectId}/credentials/${credentialId}/personal-value`
      );
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.credentials(projectId) })
  });
};

export const useUpdateCeAvAccessBundle = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({
      id,
      ...body
    }: {
      id: string;
      name?: string;
      description?: string | null;
      rules?: TCeAvAccessBundle["rules"];
    }) => {
      const { data } = await apiRequest.patch<{ accessBundle: TCeAvAccessBundle }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/access-bundles/${id}`,
        body
      );
      return data.accessBundle;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.bundles(projectId) })
  });
};

export const useUpdateCeAvSkill = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({ id, ...body }: { id: string } & Record<string, unknown>) => {
      const { data } = await apiRequest.patch<{ skill: TCeAvSkill }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/skills/${id}`,
        body
      );
      return data.skill;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.skills(projectId) })
  });
};

export const useUpdateCeAvHook = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({ id, ...body }: { id: string } & Record<string, unknown>) => {
      const { data } = await apiRequest.patch<{ hook: TCeAvHook }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/hooks/${id}`,
        body
      );
      return data.hook;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.hooks(projectId) })
  });
};

export const useDeleteCeAvQuota = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (quotaId: string) => {
      await apiRequest.delete(`/api/v1/ce/agent-vault/projects/${projectId}/quotas/${quotaId}`);
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ceAvKeys.quotas(projectId) })
  });
};

export type TCeAvSessionLogStorage = {
  projectId: string;
  storageBackend: "db" | "s3";
  s3Bucket: string | null;
  s3Region: string | null;
  s3Endpoint: string | null;
  s3Prefix: string;
  s3ForcePathStyle: boolean;
  hasS3Credentials: boolean;
  alertWebhookUrl: string | null;
};

export const useCeAvSessionLogStorage = (projectId: string) =>
  useQuery({
    queryKey: ["ce-av", "session-log-storage", projectId],
    enabled: Boolean(projectId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ storage: TCeAvSessionLogStorage }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/session-log-storage`
      );
      return data.storage;
    }
  });

export const useUpsertCeAvSessionLogStorage = (projectId: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: {
      storageBackend: "db" | "s3";
      s3Bucket?: string | null;
      s3Region?: string | null;
      s3Endpoint?: string | null;
      s3Prefix?: string;
      s3ForcePathStyle?: boolean;
      s3AccessKeyId?: string;
      s3SecretAccessKey?: string;
      alertWebhookUrl?: string | null;
    }) => {
      const { data } = await apiRequest.put<{ storage: TCeAvSessionLogStorage }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/session-log-storage`,
        body
      );
      return data.storage;
    },
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["ce-av", "session-log-storage", projectId] })
  });
};

export const useTestCeAvSessionLogStorage = (projectId: string) =>
  useMutation({
    mutationFn: async (body: {
      s3Endpoint?: string | null;
      s3Bucket?: string | null;
      s3Region?: string | null;
    }) => {
      const { data } = await apiRequest.post<{ ok: boolean; status?: number; message: string }>(
        `/api/v1/ce/agent-vault/projects/${projectId}/session-log-storage/test`,
        body
      );
      return data;
    }
  });
