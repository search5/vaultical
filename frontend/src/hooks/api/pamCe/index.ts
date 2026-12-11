import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { apiRequest } from "@app/config/request";

export type TCePamAuthType = "password" | "ssh_key" | "token" | "certificate";

export type TCePamResourceType =
  | "postgres"
  | "mysql"
  | "redis"
  | "mongodb"
  | "mssql"
  | "clickhouse"
  | "cubrid"
  | "kubernetes"
  | "ssh"
  | "web"
  | "rdp"
  | "active_directory";

export type TCePamFolder = {
  id: string;
  orgId: string;
  parentId: string | null;
  name: string;
  description: string | null;
  createdAt: string;
  updatedAt: string;
};

export type TCePamResource = {
  id: string;
  orgId: string;
  folderId: string | null;
  name: string;
  resourceType: TCePamResourceType;
  host: string;
  port: number;
  connectionConfig: Record<string, unknown>;
  healthStatus: "unknown" | "healthy" | "unhealthy";
  healthMessage: string | null;
  lastCheckedAt: string | null;
  createdAt: string;
  updatedAt: string;
};

export type TCePamAccount = {
  id: string;
  orgId: string;
  resourceId: string;
  name: string;
  username: string;
  authType: "password" | "ssh_key" | "token";
  hasCredentials: boolean;
  rotationEnabled: boolean;
  rotationIntervalDays: number | null;
  lastRotatedAt: string | null;
  nextRotationAt: string | null;
  requireApproval: boolean;
  maxSessionTtlMinutes: number;
  policyConfig: {
    blockedSqlPatterns?: string[];
    blockDropDatabase?: boolean;
    allowNativeTcp?: boolean;
  };
  createdAt: string;
  updatedAt: string;
};

export type TCePamAccessRequest = {
  id: string;
  accountId: string;
  status: "pending" | "approved" | "rejected" | "expired" | "cancelled";
  justification: string;
  ttlMinutes: number;
  isBreakGlass: boolean;
  canReview: boolean;
  createdAt: string;
};

type TCePamApprovalRequestResponse = {
  id: string;
  status: TCePamAccessRequest["status"];
  justification?: string | null;
  canReview?: boolean;
  createdAt: string;
  isBreakGlass?: boolean;
  requestData: { requestData: { accountId: string; ttlMinutes: number } };
};

const toCePamAccessRequest = (request: TCePamApprovalRequestResponse): TCePamAccessRequest => ({
  id: request.id,
  accountId: request.requestData.requestData.accountId,
  status: request.status,
  justification: request.justification ?? "",
  ttlMinutes: request.requestData.requestData.ttlMinutes,
  isBreakGlass: Boolean(request.isBreakGlass),
  canReview: Boolean(request.canReview),
  createdAt: request.createdAt
});

export type TCePamSession = {
  id: string;
  orgId: string;
  accountId: string;
  userId: string;
  accessRequestId: string | null;
  protocol: TCePamResourceType;
  status: "active" | "ended" | "terminated" | "expired";
  clientIp: string | null;
  startedAt: string;
  endedAt: string | null;
  expiresAt: string;
};

export type TCePamSessionActivity = {
  id: string;
  sessionId: string;
  eventType: string;
  payload: string;
  durationMs: number | null;
  blocked: boolean;
  occurredAt: string;
};

export type TCePamSessionRecording = {
  id: string;
  sessionId: string;
  format: "asciicast-v2" | "sql-log" | "web-log" | "rdp-frames";
  storageBackend: "db" | "object-storage";
  storageUri: string | null;
  sizeBytes: number;
  durationMs: number;
  createdAt: string;
  content?: string;
};

export type TCePamDiscoverySource = {
  id: string;
  name: string;
  provider: "network" | "aws" | "gcp" | "kubernetes" | "ldap";
  config: Record<string, unknown>;
  lastScannedAt: string | null;
};

export type TCePamDiscoveredAsset = {
  id: string;
  sourceId: string;
  name: string;
  resourceType: TCePamResourceType;
  host: string;
  port: number;
  metadata: Record<string, unknown>;
  status: "discovered" | "imported" | "ignored";
  importedResourceId: string | null;
};

export type TCePamPosturePolicy = {
  id: string;
  name: string;
  isActive: boolean;
  rules: {
    allowedOs?: string[];
    minOsVersion?: string;
    requireDiskEncryption?: boolean;
    requireFirewall?: boolean;
    requireMtlsCert?: boolean;
  };
};

export const cePamKeys = {
  all: () => ["ce-pam"] as const,
  folders: () => ["ce-pam", "folders"] as const,
  templates: () => ["ce-pam", "templates"] as const,
  resources: () => ["ce-pam", "resources"] as const,
  accounts: () => ["ce-pam", "accounts"] as const,
  accessRequests: () => ["ce-pam", "access-requests"] as const,
  sessions: () => ["ce-pam", "sessions"] as const,
  schema: (sessionId: string) => ["ce-pam", "schema", sessionId] as const,
  activities: (sessionId: string, search?: string) =>
    ["ce-pam", "activities", sessionId, search ?? ""] as const,
  discovery: () => ["ce-pam", "discovery"] as const,
  posture: () => ["ce-pam", "posture"] as const
};

export type TCePamTemplate = {
  id: string;
  name: string;
  resourceType: TCePamResourceType;
  authType: TCePamAuthType;
  defaultPort: number | null;
  defaultRotationIntervalDays: number | null;
  defaultMaxSessionTtlMinutes: number;
};

export const useCePamTemplates = () =>
  useQuery({
    queryKey: cePamKeys.templates(),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ templates: TCePamTemplate[] }>(
        "/api/v1/ce/pam/templates"
      );
      return data.templates;
    }
  });

export const useCreateCePamTemplate = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: {
      name: string;
      resourceType: TCePamResourceType;
      authType: TCePamAuthType;
      defaultPort?: number | null;
      defaultRotationIntervalDays?: number | null;
      defaultMaxSessionTtlMinutes?: number;
    }) => {
      const { data } = await apiRequest.post<{ template: TCePamTemplate }>(
        "/api/v1/ce/pam/templates",
        payload
      );
      return data.template;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.templates() })
  });
};

export const useDeleteCePamTemplate = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => {
      const { data } = await apiRequest.delete<{ deleted: boolean }>(
        `/api/v1/ce/pam/templates/${id}`
      );
      return data;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.templates() })
  });
};

export const useCePamFolders = () =>
  useQuery({
    queryKey: cePamKeys.folders(),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ folders: TCePamFolder[] }>("/api/v1/ce/pam/folders");
      return data.folders;
    }
  });

export const useCreateCePamFolder = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: { name: string; description?: string | null }) => {
      const { data } = await apiRequest.post<{ folder: TCePamFolder }>(
        "/api/v1/ce/pam/folders",
        payload
      );
      return data.folder;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.folders() })
  });
};

export const useCePamResources = () =>
  useQuery({
    queryKey: cePamKeys.resources(),
    queryFn: async () => {
      const { data } = await apiRequest.get<{
        resources: TCePamResource[];
        activeRecordingBackend: "db" | "object-storage";
      }>("/api/v1/ce/pam/resources");
      return data;
    }
  });

export const useCreateCePamResource = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: {
      name: string;
      resourceType: TCePamResourceType;
      host: string;
      port?: number;
      folderId?: string | null;
      connectionConfig?: Record<string, unknown>;
    }) => {
      const { data } = await apiRequest.post<{ resource: TCePamResource }>(
        "/api/v1/ce/pam/resources",
        payload
      );
      return data.resource;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.resources() })
  });
};

export const useDeleteCePamResource = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => {
      const { data } = await apiRequest.delete<{ deleted: boolean }>(
        `/api/v1/ce/pam/resources/${id}`
      );
      return data;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.all() })
  });
};

export const useHeartbeatCePamResource = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => {
      const { data } = await apiRequest.post<{
        healthy: boolean;
        latencyMs: number;
        message: string;
      }>(`/api/v1/ce/pam/resources/${id}/heartbeat`);
      return data;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.resources() })
  });
};

export const useCePamAccounts = () =>
  useQuery({
    queryKey: cePamKeys.accounts(),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ accounts: TCePamAccount[] }>(
        "/api/v1/ce/pam/accounts"
      );
      return data.accounts;
    }
  });

export const useCreateCePamAccount = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: {
      resourceId: string;
      name: string;
      username: string;
      authType?: "password" | "ssh_key" | "token";
      credentials: { password?: string; privateKey?: string; token?: string };
      rotationEnabled?: boolean;
      rotationIntervalDays?: number | null;
      requireApproval?: boolean;
      maxSessionTtlMinutes?: number;
    }) => {
      const { data } = await apiRequest.post<{ account: TCePamAccount }>(
        "/api/v1/ce/pam/accounts",
        payload
      );
      return data.account;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.accounts() })
  });
};

export const useRotateCePamAccount = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({ id, skipRemoteUpdate }: { id: string; skipRemoteUpdate?: boolean }) => {
      const { data } = await apiRequest.post<{ account: TCePamAccount; rotatedAt: string }>(
        `/api/v1/ce/pam/accounts/${id}/rotate`,
        { skipRemoteUpdate }
      );
      return data;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.accounts() })
  });
};

export const useCePamAccessRequests = () =>
  useQuery({
    queryKey: cePamKeys.accessRequests(),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ requests: TCePamApprovalRequestResponse[] }>(
        "/api/v1/ce/pam-approval/requests"
      );
      return data.requests.map(toCePamAccessRequest);
    }
  });

export const useCreateCePamAccessRequest = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: {
      accountId: string;
      justification: string;
      ttlMinutes: number;
    }) => {
      const { data } = await apiRequest.post<{ request: TCePamApprovalRequestResponse }>(
        "/api/v1/ce/pam-approval/requests",
        payload
      );
      return toCePamAccessRequest(data.request);
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.accessRequests() })
  });
};

export const useReviewCePamAccessRequest = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({
      id,
      decision,
      comment
    }: {
      id: string;
      decision: "approve" | "reject";
      comment?: string;
    }) => {
      const { data } = await apiRequest.post(
        `/api/v1/approval-policies/ce-pam-access/requests/${id}/${decision}`,
        { comment }
      );
      return data;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.accessRequests() })
  });
};

export const useCePamSessions = () =>
  useQuery({
    queryKey: cePamKeys.sessions(),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ sessions: TCePamSession[] }>(
        "/api/v1/ce/pam/sessions"
      );
      return data.sessions;
    }
  });

export const useIssueCePamSessionTicket = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({
      accountId,
      enableNativeTcp,
      devicePosture
    }: {
      accountId: string;
      enableNativeTcp?: boolean;
      devicePosture?: {
        os?: string;
        osVersion?: string;
        diskEncrypted?: boolean;
        firewallEnabled?: boolean;
        mtlsCertValid?: boolean;
      };
    }) => {
      const { data } = await apiRequest.post<{
        session: TCePamSession;
        ticket: string;
        nativeTcp: { listenHost: string; listenPort: number } | null;
        webProxyPath: string | null;
        wsPath: string | null;
      }>(`/api/v1/ce/pam/accounts/${accountId}/session-ticket`, {
        enableNativeTcp,
        devicePosture
      });
      return data;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.sessions() })
  });
};

export const useTerminateCePamSession = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (sessionId: string) => {
      const { data } = await apiRequest.post<{ session: TCePamSession }>(
        `/api/v1/ce/pam/sessions/${sessionId}/terminate`
      );
      return data.session;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.sessions() })
  });
};

export const useExecuteCePamSql = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({ sessionId, sql }: { sessionId: string; sql: string }) => {
      const { data } = await apiRequest.post<{
        columns: string[];
        rows: Record<string, unknown>[];
        rowCount: number;
        durationMs: number;
      }>(`/api/v1/ce/pam/sessions/${sessionId}/sql`, { sql });
      return data;
    },
    onSettled: (_data, _err, vars) =>
      qc.invalidateQueries({ queryKey: cePamKeys.activities(vars.sessionId) })
  });
};

export type TCePamSchemaItem = {
  schema: string;
  name: string;
  kind: "table" | "collection" | "keyspace" | "view";
  sampleQuery: string;
};

export const useCePamSessionSchema = (sessionId: string) =>
  useQuery({
    queryKey: cePamKeys.schema(sessionId),
    enabled: Boolean(sessionId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ items: TCePamSchemaItem[] }>(
        `/api/v1/ce/pam/sessions/${sessionId}/schema`
      );
      return data.items;
    }
  });

export const useCePamSessionActivities = (sessionId: string, search?: string) =>
  useQuery({
    queryKey: cePamKeys.activities(sessionId, search),
    enabled: Boolean(sessionId),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ activities: TCePamSessionActivity[] }>(
        `/api/v1/ce/pam/sessions/${sessionId}/activities`,
        { params: search ? { search } : undefined }
      );
      return data.activities;
    }
  });

export const useSaveCePamRecording = () =>
  useMutation({
    mutationFn: async ({
      sessionId,
      format,
      content,
      durationMs
    }: {
      sessionId: string;
      format: "asciicast-v2" | "sql-log" | "web-log" | "rdp-frames";
      content: string;
      durationMs?: number;
    }) => {
      const { data } = await apiRequest.post<{ recording: TCePamSessionRecording }>(
        `/api/v1/ce/pam/sessions/${sessionId}/recording`,
        { format, content, durationMs }
      );
      return data.recording;
    }
  });

export const fetchCePamRecording = async (sessionId: string) => {
  const { data } = await apiRequest.get<{ recording: TCePamSessionRecording }>(
    `/api/v1/ce/pam/sessions/${sessionId}/recording`
  );
  return data.recording;
};

export const useCePamDiscovery = () =>
  useQuery({
    queryKey: cePamKeys.discovery(),
    queryFn: async () => {
      const { data } = await apiRequest.get<{
        sources: TCePamDiscoverySource[];
        assets: TCePamDiscoveredAsset[];
      }>("/api/v1/ce/pam/discovery/sources");
      return data;
    }
  });

export const useCreateCePamDiscoverySource = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: {
      name: string;
      provider: "network" | "aws" | "gcp" | "kubernetes" | "ldap";
      config: Record<string, unknown>;
    }) => {
      const { data } = await apiRequest.post<{ source: TCePamDiscoverySource }>(
        "/api/v1/ce/pam/discovery/sources",
        payload
      );
      return data.source;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.discovery() })
  });
};

export const useScanCePamDiscoverySource = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (sourceId: string) => {
      const { data } = await apiRequest.post<{
        scannedCount: number;
        discovered: TCePamDiscoveredAsset[];
      }>(`/api/v1/ce/pam/discovery/sources/${sourceId}/scan`, {});
      return data;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.discovery() })
  });
};

export const useImportCePamDiscoveredAsset = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (assetId: string) => {
      const { data } = await apiRequest.post<{ resource: TCePamResource }>(
        `/api/v1/ce/pam/discovery/assets/${assetId}/import`,
        {}
      );
      return data.resource;
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: cePamKeys.discovery() });
      qc.invalidateQueries({ queryKey: cePamKeys.resources() });
    }
  });
};

export const useCePamPosturePolicies = () =>
  useQuery({
    queryKey: cePamKeys.posture(),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ policies: TCePamPosturePolicy[] }>(
        "/api/v1/ce/pam/device-posture/policies"
      );
      return data.policies;
    }
  });

export const useCreateCePamPosturePolicy = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (payload: {
      name: string;
      isActive?: boolean;
      rules: TCePamPosturePolicy["rules"];
    }) => {
      const { data } = await apiRequest.post<{ policy: TCePamPosturePolicy }>(
        "/api/v1/ce/pam/device-posture/policies",
        payload
      );
      return data.policy;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.posture() })
  });
};

export const useDeleteCePamPosturePolicy = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => {
      const { data } = await apiRequest.delete<{ deleted: boolean }>(
        `/api/v1/ce/pam/device-posture/policies/${id}`
      );
      return data;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.posture() })
  });
};

export const useUpdateCePamFolder = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({
      id,
      ...body
    }: {
      id: string;
      name?: string;
      description?: string | null;
      parentId?: string | null;
    }) => {
      const { data } = await apiRequest.patch<{ folder: TCePamFolder }>(
        `/api/v1/ce/pam/folders/${id}`,
        body
      );
      return data.folder;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.folders() })
  });
};

export const useDeleteCePamFolder = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => {
      await apiRequest.delete(`/api/v1/ce/pam/folders/${id}`);
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.folders() })
  });
};

export const useUpdateCePamResource = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({
      id,
      ...body
    }: {
      id: string;
      name?: string;
      host?: string;
      port?: number;
      folderId?: string | null;
      connectionConfig?: Record<string, unknown>;
    }) => {
      const { data } = await apiRequest.patch<{ resource: TCePamResource }>(
        `/api/v1/ce/pam/resources/${id}`,
        body
      );
      return data.resource;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.resources() })
  });
};

export const useUpdateCePamAccount = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({
      id,
      ...body
    }: {
      id: string;
      name?: string;
      username?: string;
      rotationEnabled?: boolean;
      rotationIntervalDays?: number | null;
      requireApproval?: boolean;
      maxSessionTtlMinutes?: number;
      policyConfig?: Record<string, unknown>;
      credentials?: Record<string, unknown>;
    }) => {
      const { data } = await apiRequest.patch<{ account: TCePamAccount }>(
        `/api/v1/ce/pam/accounts/${id}`,
        body
      );
      return data.account;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.accounts() })
  });
};

export const useDeleteCePamAccount = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => {
      await apiRequest.delete(`/api/v1/ce/pam/accounts/${id}`);
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.accounts() })
  });
};

export const useUpdateCePamTemplate = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({
      id,
      ...body
    }: {
      id: string;
      name?: string;
      defaults?: Record<string, unknown>;
    }) => {
      const { data } = await apiRequest.patch<{ template: TCePamTemplate }>(
        `/api/v1/ce/pam/templates/${id}`,
        body
      );
      return data.template;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.templates() })
  });
};

export const useDeleteCePamDiscoverySource = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => {
      await apiRequest.delete(`/api/v1/ce/pam/discovery/sources/${id}`);
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.discovery() })
  });
};

export const useUpdateCePamPosturePolicy = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({
      id,
      ...body
    }: {
      id: string;
      name?: string;
      isActive?: boolean;
      rules?: TCePamPosturePolicy["rules"];
    }) => {
      const { data } = await apiRequest.patch<{ policy: TCePamPosturePolicy }>(
        `/api/v1/ce/pam/device-posture/policies/${id}`,
        body
      );
      return data.policy;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: cePamKeys.posture() })
  });
};

export type TCePamRecordingStorageSettings = {
  recordingStorageBackend: "db" | "object-storage";
  recordingRetentionDays: number;
  recordingStorageType: "default" | "external" | "s3-compatible" | "azure-blob" | null;
  storageAppConnectionId: string | null;
  storageBucket: string | null;
  storageRegion: string | null;
  storageKeyPrefix: string | null;
};

export type TCePamRecordingStorageBody = {
  recordingStorageBackend: "db" | "object-storage";
  recordingRetentionDays?: number;
  recordingStorageType?: TCePamRecordingStorageSettings["recordingStorageType"];
  storageAppConnectionId?: string | null;
  storageBucket?: string | null;
  storageRegion?: string | null;
  storageKeyPrefix?: string | null;
};

export const useCePamRecordingStorageSettings = () =>
  useQuery({
    queryKey: ["ce-pam", "recording-storage"],
    queryFn: async () => {
      const { data } = await apiRequest.get<{ settings: TCePamRecordingStorageSettings }>(
        "/api/v1/ce/pam/settings/recording-storage"
      );
      return data.settings;
    }
  });

export const useUpsertCePamRecordingStorageSettings = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: TCePamRecordingStorageBody) => {
      const { data } = await apiRequest.put<{ settings: TCePamRecordingStorageSettings }>(
        "/api/v1/ce/pam/settings/recording-storage",
        body
      );
      return data.settings;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ["ce-pam", "recording-storage"] })
  });
};

export const useTestCePamRecordingStorageSettings = () =>
  useMutation({
    mutationFn: async (body: TCePamRecordingStorageBody) => {
      const { data } = await apiRequest.post<{ ok: boolean; message: string }>(
        "/api/v1/ce/pam/settings/recording-storage/test",
        body
      );
      return data;
    }
  });

export type TCePamApprovalPolicy = {
  id: string;
  name: string;
  targetType: "account" | "resource";
  targetId: string;
  maxTtlMinutes: number | null;
  approvalsRequired: number;
};

type TCePamApprovalPolicyResponse = {
  id: string;
  name: string;
  conditions: { conditions: { targetType: "account" | "resource"; targetId: string } };
  constraints: { constraints: { maxTtlMinutes: number | null } };
  steps: { requiredApprovals: number }[];
};

const toCePamApprovalPolicy = (policy: TCePamApprovalPolicyResponse): TCePamApprovalPolicy => ({
  id: policy.id,
  name: policy.name,
  targetType: policy.conditions.conditions.targetType,
  targetId: policy.conditions.conditions.targetId,
  maxTtlMinutes: policy.constraints.constraints.maxTtlMinutes,
  approvalsRequired: policy.steps.reduce((total, step) => total + step.requiredApprovals, 0)
});

export const useCePamApprovalPolicies = () =>
  useQuery({
    queryKey: ["ce-pam", "approval-policies"],
    queryFn: async () => {
      const { data } = await apiRequest.get<{ policies: TCePamApprovalPolicyResponse[] }>(
        "/api/v1/ce/pam-approval/policies"
      );
      return data.policies.map(toCePamApprovalPolicy);
    }
  });

export const useCreateCePamApprovalPolicy = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: {
      name: string;
      targetType: "account" | "resource";
      targetId: string;
      approverUserIds: string[];
      requiredApprovals: number;
      maxTtlMinutes?: number | null;
      allowedSelfApprovals?: boolean;
    }) => {
      const { data } = await apiRequest.post("/api/v1/ce/pam-approval/policies", {
        name: body.name,
        targetType: body.targetType,
        targetId: body.targetId,
        steps: [
          {
            requiredApprovals: body.requiredApprovals,
            approvers: body.approverUserIds.map((id) => ({ type: "user", id }))
          }
        ],
        constraints: {
          allowedSelfApprovals: body.allowedSelfApprovals ?? false,
          maxTtlMinutes: body.maxTtlMinutes ?? null
        }
      });
      return data;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ["ce-pam", "approval-policies"] })
  });
};

export const useDeleteCePamApprovalPolicy = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (policyId: string) => {
      await apiRequest.delete(`/api/v1/ce/pam-approval/policies/${policyId}`);
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ["ce-pam", "approval-policies"] })
  });
};
