export type TPamResourceType =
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
export type TPamAuthType = "password" | "ssh_key" | "token";
export type TPamHealthStatus = "unknown" | "healthy" | "unhealthy";
export type TPamAccessRequestStatus = "pending" | "approved" | "rejected" | "expired";
export type TPamSessionStatus = "active" | "ended" | "terminated" | "expired";
export type TPamRecordingFormat = "asciicast-v2" | "sql-log" | "web-log" | "rdp-frames";
export type TPamRecordingStorageBackend = "db" | "s3";

export type TPamFolderRow = {
  id: string;
  orgId: string;
  parentId: string | null;
  name: string;
  description: string | null;
  createdAt: Date;
  updatedAt: Date;
};

export type TPamResourceRow = {
  id: string;
  orgId: string;
  folderId: string | null;
  name: string;
  resourceType: TPamResourceType;
  host: string;
  port: number;
  connectionConfig: Record<string, unknown>;
  caCert: string | null;
  tlsRejectUnauthorized: boolean;
  healthStatus: TPamHealthStatus;
  healthMessage: string | null;
  lastCheckedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
};

export type TPamAccountPolicyConfig = {
  blockedSqlPatterns?: string[];
  blockDropDatabase?: boolean;
  allowNativeTcp?: boolean;
};

export type TPamAccountRow = {
  id: string;
  orgId: string;
  resourceId: string;
  name: string;
  username: string;
  authType: TPamAuthType;
  encryptedCredentials: Buffer;
  rotationEnabled: boolean;
  rotationIntervalDays: number | null;
  lastRotatedAt: Date | null;
  nextRotationAt: Date | null;
  requireApproval: boolean;
  maxSessionTtlMinutes: number;
  policyConfig: TPamAccountPolicyConfig;
  createdAt: Date;
  updatedAt: Date;
};

export type TPamAccountPublic = Omit<TPamAccountRow, "encryptedCredentials"> & {
  hasCredentials: boolean;
};

export type TPamAccountCredentials = {
  password?: string;
  privateKey?: string;
  passphrase?: string;
  token?: string;
  headerName?: string;
};

export type TPamTemplateRow = {
  id: string;
  orgId: string;
  name: string;
  resourceType: TPamResourceType;
  defaults: Record<string, unknown>;
  createdAt: Date;
  updatedAt: Date;
};

export type TPamAccessRequestRow = {
  id: string;
  orgId: string;
  accountId: string;
  requesterUserId: string;
  status: TPamAccessRequestStatus;
  justification: string;
  ttlMinutes: number;
  isBreakGlass: boolean;
  approverUserId: string | null;
  reviewComment: string | null;
  reviewedAt: Date | null;
  expiresAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
};

export type TPamSessionRow = {
  id: string;
  orgId: string;
  accountId: string;
  userId: string;
  accessRequestId: string | null;
  protocol: TPamResourceType;
  status: TPamSessionStatus;
  clientIp: string | null;
  startedAt: Date;
  endedAt: Date | null;
  expiresAt: Date;
  terminatedByUserId: string | null;
};

export type TPamSessionActivityRow = {
  id: string;
  sessionId: string;
  orgId: string;
  eventType: string;
  payload: string;
  durationMs: number | null;
  blocked: boolean;
  occurredAt: Date;
};

export type TPamSessionRecordingRow = {
  id: string;
  sessionId: string;
  orgId: string;
  format: TPamRecordingFormat;
  storageBackend: TPamRecordingStorageBackend;
  encryptedBlob: Buffer | null;
  storageUri: string | null;
  sizeBytes: number;
  durationMs: number;
  createdAt: Date;
};

export type TPamDiscoveryProvider =
  | "network"
  | "aws"
  | "gcp"
  | "kubernetes"
  | "ldap"
  | "database"
  | "unix_ssh";

export type TPamDiscoverySourceRow = {
  id: string;
  orgId: string;
  name: string;
  provider: TPamDiscoveryProvider;
  config: Record<string, unknown>;
  lastScannedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
};

export type TPamDiscoveredAssetRow = {
  id: string;
  orgId: string;
  sourceId: string;
  name: string;
  resourceType: TPamResourceType;
  host: string;
  port: number;
  metadata: Record<string, unknown>;
  status: "discovered" | "imported" | "ignored";
  importedResourceId: string | null;
  createdAt: Date;
  updatedAt: Date;
};

export type TPamDevicePostureRules = {
  allowedOs?: string[];
  minOsVersion?: string;
  requireDiskEncryption?: boolean;
  requireFirewall?: boolean;
  requireMtlsCert?: boolean;
};

export type TPamDevicePosturePolicyRow = {
  id: string;
  orgId: string;
  name: string;
  isActive: boolean;
  rules: TPamDevicePostureRules;
  createdAt: Date;
  updatedAt: Date;
};

export type TPamDevicePostureSnapshot = {
  os?: string;
  osVersion?: string;
  diskEncrypted?: boolean;
  firewallEnabled?: boolean;
  mtlsCertValid?: boolean;
};

export type TPamRecordingStorageSaveInput = {
  orgId: string;
  sessionId: string;
  recordingId: string;
  cipherTextBlob: Buffer;
};

export type TPamRecordingStorageSaveResult = {
  storageBackend: TPamRecordingStorageBackend;
  encryptedBlob: Buffer | null;
  storageUri: string | null;
  sizeBytes: number;
};

export type TPamRecordingStorage = {
  backend: TPamRecordingStorageBackend;
  save: (input: TPamRecordingStorageSaveInput) => Promise<TPamRecordingStorageSaveResult>;
  load: (record: Pick<TPamSessionRecordingRow, "storageBackend" | "encryptedBlob" | "storageUri">) => Promise<Buffer>;
};
