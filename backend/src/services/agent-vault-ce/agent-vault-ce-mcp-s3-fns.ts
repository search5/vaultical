import { BadRequestError } from "@app/lib/errors";

export const skillsToMcpToolList = (
  skills: Array<{
    name: string;
    method: string;
    pathTemplate: string;
    riskLevel: string;
    inputSchema: Record<string, unknown>;
  }>
) =>
  skills.map((s) => ({
    name: s.name,
    description: `CE Agent Vault Skill (${s.method} ${s.pathTemplate}, risk=${s.riskLevel})`,
    inputSchema:
      s.inputSchema && Object.keys(s.inputSchema).length > 0
        ? s.inputSchema
        : { type: "object", properties: {} }
  }));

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
