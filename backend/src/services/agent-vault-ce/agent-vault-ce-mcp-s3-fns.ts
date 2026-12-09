import { BadRequestError } from "@app/lib/errors";

export const BUILTIN_AGENT_VAULT_MCP_TOOLS = [
  {
    name: "agent_vault_list_credentials",
    description:
      "List available Agent Vault service credentials (slug, baseUrl, authType, allowedHosts) without exposing secret payloads.",
    inputSchema: { type: "object", properties: {} }
  },
  {
    name: "agent_vault_proxy_request",
    description:
      "Execute an HTTP API request through Agent Vault using a registered credentialSlug. Credentials are injected server-side and redacted from responses.",
    inputSchema: {
      type: "object",
      properties: {
        credentialSlug: { type: "string", description: "Slug of the registered Agent Vault credential" },
        method: {
          type: "string",
          enum: ["GET", "POST", "PUT", "PATCH", "DELETE"],
          description: "HTTP method (default: GET)"
        },
        path: { type: "string", description: "Request path relative to credential baseUrl (e.g. /api/status)" },
        targetUrl: { type: "string", description: "Optional full URL when overriding baseUrl (must match allowedHosts)" },
        body: { type: "string", description: "Optional request body (JSON string)" }
      },
      required: ["credentialSlug"]
    }
  },
  {
    name: "agent_vault_list_skills",
    description: "List custom Agent Vault skills registered in the current project.",
    inputSchema: { type: "object", properties: {} }
  },
  {
    name: "agent_vault_list_variables",
    description:
      "List project variables available for skill templates (secret variable values are redacted).",
    inputSchema: { type: "object", properties: {} }
  }
];

export const skillsToMcpToolList = (
  skills: Array<{
    name: string;
    method: string;
    pathTemplate: string;
    riskLevel: string;
    inputSchema: Record<string, unknown>;
  }>
) => [
  ...BUILTIN_AGENT_VAULT_MCP_TOOLS,
  ...skills.map((s) => ({
    name: s.name,
    description: `CE Agent Vault Skill (${s.method} ${s.pathTemplate}, risk=${s.riskLevel})`,
    inputSchema:
      s.inputSchema && Object.keys(s.inputSchema).length > 0
        ? s.inputSchema
        : { type: "object", properties: {} }
  }))
];

export const validateAvS3StorageInput = (input: {
  storageBackend: "db" | "s3";
  s3Bucket?: string | null;
  s3Region?: string | null;
  s3Endpoint?: string | null;
  s3Prefix?: string | null;
  s3ForcePathStyle?: boolean;
  alertWebhookUrl?: string | null;
}) => {
  if (input.storageBackend === "s3" && !input.s3Bucket?.trim()) {
    throw new BadRequestError({
      message: "s3Bucket is required when storageBackend is 's3'."
    });
  }
  const rawPrefix = (input.s3Prefix?.trim() || "agent-vault-logs/").replace(/^\/+/, "");
  const normalizedPrefix = rawPrefix.endsWith("/") ? rawPrefix : `${rawPrefix}/`;
  return {
    storageBackend: input.storageBackend,
    s3Bucket: input.s3Bucket?.trim() || null,
    s3Region: input.s3Region?.trim() || "us-east-1",
    s3Endpoint: input.s3Endpoint?.trim() || null,
    s3Prefix: normalizedPrefix,
    s3ForcePathStyle: Boolean(input.s3ForcePathStyle),
    alertWebhookUrl: input.alertWebhookUrl?.trim() || null
  };
};

export const buildAvS3LogObjectKey = ({
  prefix,
  projectId,
  logId,
  date = new Date()
}: {
  prefix: string;
  projectId: string;
  logId: string;
  date?: Date;
}) => {
  const cleanPrefix = prefix.replace(/^\/+/, "").replace(/\/+$/, "");
  const yyyyMmDd = date.toISOString().slice(0, 10);
  return `${cleanPrefix}/${projectId}/${yyyyMmDd}/${logId}.enc`;
};
