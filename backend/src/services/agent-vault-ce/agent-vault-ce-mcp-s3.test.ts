import { describe, expect, it } from "vitest";

import {
  buildAvS3LogObjectKey,
  skillsToMcpToolList,
  validateAvS3StorageInput
} from "./agent-vault-ce-mcp-s3-fns";

describe("agent-vault-ce-mcp-s3-fns (Stage 8 MCP & S3 Session Logs TDD)", () => {
  it("converts CE Agent Vault skills into MCP tools/list format", () => {
    const tools = skillsToMcpToolList([
      {
        name: "db_password_login",
        method: "POST",
        pathTemplate: "/skill-login",
        riskLevel: "medium",
        inputSchema: { type: "object", properties: { env: { type: "string" } }, required: ["env"] }
      }
    ]);
    expect(tools).toHaveLength(5);
    expect(tools.map((t) => t.name)).toContain("agent_vault_list_credentials");
    expect(tools.map((t) => t.name)).toContain("agent_vault_proxy_request");
    const customTool = tools.find((t) => t.name === "db_password_login")!;
    expect(customTool.description).toContain("POST /skill-login");
    expect(customTool.inputSchema.required).toEqual(["env"]);
  });

  it("validates S3 session log storage input and builds deterministic encrypted key path", () => {
    expect(() =>
      validateAvS3StorageInput({ storageBackend: "s3", s3Bucket: "" })
    ).toThrow(/s3Bucket/i);

    const key = buildAvS3LogObjectKey({
      prefix: "agent-vault-logs/",
      projectId: "proj-1",
      logId: "log-123",
      date: new Date("2026-12-10T10:00:00Z")
    });
    expect(key).toBe("agent-vault-logs/proj-1/2026-12-10/log-123.enc");
  });
});
