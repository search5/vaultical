export type TAvAuthType =
  | "api_key_header"
  | "bearer_token"
  | "basic_auth"
  | "query_param"
  | "custom_headers"
  | "oauth2_client_credentials";

export type TAvServiceType = "http" | "mcp";

export type TAvMcpTransport = "streamable-http" | "sse";

export type TAvCredentialPayload = {
  apiKey?: string;
  headerName?: string;
  token?: string;
  username?: string;
  password?: string;
  queryParamName?: string;
  customHeaders?: Record<string, string>;
  clientId?: string;
  clientSecret?: string;
  tokenUrl?: string;
};

export type TAvCredentialRow = {
  id: string;
  projectId: string;
  orgId: string;
  name: string;
  slug: string;
  authType: TAvAuthType;
  encryptedPayload: Buffer;
  baseUrl: string | null;
  allowedHosts: string[];
  allowedMethods: string[];
  allowedPathPatterns: string[];
  allowPrivateNetwork: boolean;
  serviceType: TAvServiceType;
  transport: TAvMcpTransport | null;
  allowedTools: string[] | null;
  createdAt: Date;
  updatedAt: Date;
};

export type TAvCredentialPublic = Omit<TAvCredentialRow, "encryptedPayload"> & {
  hasCredentials: boolean;
};

export type TAvSessionRow = {
  id: string;
  projectId: string;
  orgId: string;
  name: string;
  actorType: string;
  actorId: string;
  tokenPrefix: string;
  tokenHash: string;
  bundleIds: string[];
  delegationId: string | null;
  expiresAt: Date;
  revokedAt: Date | null;
  lastUsedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
};

export type TAvAccessBundleRule = {
  credentialId: string;
  methods?: string[];
  pathPatterns?: string[];
};

export type TAvAccessBundleRow = {
  id: string;
  projectId: string;
  name: string;
  description: string | null;
  rules: TAvAccessBundleRule[];
  createdAt: Date;
  updatedAt: Date;
};

export type TAvDelegationRow = {
  id: string;
  projectId: string;
  delegatorUserId: string;
  delegateeName: string;
  bundleId: string | null;
  maxCalls: number | null;
  usedCalls: number;
  expiresAt: Date;
  revokedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
};

export type TAvOAuthConnectionRow = {
  id: string;
  projectId: string;
  orgId: string;
  name: string;
  provider: string;
  clientId: string;
  encryptedClientSecret: Buffer;
  authorizeUrl: string;
  tokenUrl: string;
  scopes: string;
  credentialId: string | null;
  createdAt: Date;
  updatedAt: Date;
};

export type TAvOAuthUserTokenRow = {
  id: string;
  connectionId: string;
  userId: string;
  encryptedTokens: Buffer;
  expiresAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
};

export type TAvVariableRow = {
  id: string;
  projectId: string;
  key: string;
  value: string;
  description: string | null;
  createdAt: Date;
  updatedAt: Date;
};

export type TAvProxyCaRow = {
  id: string;
  projectId: string;
  orgId: string;
  commonName: string;
  certificatePem: string;
  encryptedPrivateKey: Buffer;
  expiresAt: Date;
  createdAt: Date;
  updatedAt: Date;
};

export type TAvSkillRow = {
  id: string;
  projectId: string;
  name: string;
  credentialId: string | null;
  method: string;
  pathTemplate: string;
  inputSchema: Record<string, unknown>;
  riskLevel: "low" | "medium" | "high";
  requireApproval: boolean;
  createdAt: Date;
  updatedAt: Date;
};

export type TAvHookStage = "pre" | "post";
export type TAvHookType = "pii_redact" | "regex_block" | "webhook" | "approval";

export type TAvHookRow = {
  id: string;
  projectId: string;
  name: string;
  stage: TAvHookStage;
  hookType: TAvHookType;
  config: Record<string, unknown>;
  isActive: boolean;
  priority: number;
  createdAt: Date;
  updatedAt: Date;
};

export type TAvSessionLogRow = {
  id: string;
  sessionId: string;
  projectId: string;
  orgId: string;
  credentialId: string | null;
  method: string;
  targetUrl: string;
  statusCode: number | null;
  latencyMs: number;
  decision: "allowed" | "blocked" | "redacted" | "rate_limited" | "pending_approval";
  hookNotes: string | null;
  host: string | null;
  port: number | null;
  path: string | null;
  serviceType: TAvServiceType | null;
  mcp: Array<{ tool: string | null }> | null;
  createdAt: Date;
};

export type TAvQuotaRow = {
  id: string;
  projectId: string;
  scopeType: "project" | "session" | "bundle";
  scopeId: string;
  rpmLimit: number | null;
  dailyRequestLimit: number | null;
  monthlyTokenLimit: number | null;
  monthlyCostCentsLimit: number | null;
  createdAt: Date;
  updatedAt: Date;
};

export type TAvUsageRecordRow = {
  id: string;
  projectId: string;
  orgId: string;
  sessionId: string | null;
  credentialId: string | null;
  provider: string;
  model: string | null;
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
  estimatedCostMicroUsd: number;
  createdAt: Date;
};
