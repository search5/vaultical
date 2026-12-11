import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Badge } from "@infisical/cipher/ui/badge";
import { Button } from "@infisical/cipher/ui/button";
import { Input } from "@infisical/cipher/ui/input";
import { Stack } from "@infisical/cipher/ui/layout";
import { SettingsCard } from "@infisical/cipher/ui/settings-card";
import { toast } from "@infisical/cipher/ui/sonner";

import {
  useCeAvCredentials,
  useCeAvUsageSummary,
  useCreateCeAvCredential,
  useDeleteCeAvCredential,
  useUpdateCeAvCredential,
  type TCeAvMcpTransport
} from "@app/hooks/api/agentVaultCe";

const CeAvAllowedToolsEditor = ({
  initial,
  disabled,
  onSave
}: {
  initial: string[] | null;
  disabled: boolean;
  onSave: (tools: string[] | null) => Promise<void>;
}) => {
  const [value, setValue] = useState((initial ?? []).join(", "));
  return (
    <div style={{ display: "flex", gap: 4 }} data-testid="ce-av-cred-tools-editor">
      <Input
        aria-label="Allowed tools"
        placeholder="Allowed tools (empty allows all)"
        value={value}
        onChange={(e) => setValue(e.target.value)}
      />
      <Button
        type="button"
        size="sm"
        disabled={disabled}
        onClick={async () => {
          const tools = value
            .split(",")
            .map((tool) => tool.trim())
            .filter(Boolean);
          await onSave(tools.length > 0 ? tools : null);
        }}
      >
        Save tools
      </Button>
    </div>
  );
};

export const CeAgentVaultPanel = ({ projectId }: { projectId: string }) => {
  const { t } = useTranslation();
  const { data: credentials = [] } = useCeAvCredentials(projectId);
  const { data: usage } = useCeAvUsageSummary(projectId);
  const createCred = useCreateCeAvCredential(projectId);
  const deleteCred = useDeleteCeAvCredential(projectId);
  const updateCred = useUpdateCeAvCredential(projectId);

  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [secret, setSecret] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [isMcp, setIsMcp] = useState(false);
  const [transport, setTransport] = useState<TCeAvMcpTransport>("streamable-http");
  const [allowedTools, setAllowedTools] = useState("");

  return (
    <Stack gap={12} data-testid="ce-av-v4-panel">
      <SettingsCard
        title={t("ce.agentVault.servicesTitle", {
          defaultValue: "CE Agent Vault Credentials & SSRF Policy"
        })}
        description={t("ce.agentVault.servicesDesc", {
          defaultValue:
            "Store API keys with KMS encryption and strict host/method/SSRF policies. Plaintext is never exposed to agents."
        })}
        badges={
          <Badge tone="outline">
            {usage?.totalRequests ?? 0} reqs · {usage?.totalTokens ?? 0} tokens
          </Badge>
        }
      >
        <Stack gap={8}>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <Input placeholder="Name" value={name} onChange={(e) => setName(e.target.value)} />
            <Input placeholder="Slug" value={slug} onChange={(e) => setSlug(e.target.value)} />
            <Input
              type="password"
              placeholder="Bearer Token / API Key"
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
            />
            <Input
              placeholder={isMcp ? "MCP server URL" : "Base URL"}
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
            />
            <label htmlFor="ce-av-v4-is-mcp" style={{ display: "flex", alignItems: "center", gap: 4 }}>
              <input id="ce-av-v4-is-mcp" type="checkbox" checked={isMcp} onChange={(e) => setIsMcp(e.target.checked)} />
              MCP server
            </label>
            {isMcp && (
              <>
                <select
                  aria-label="Transport"
                  value={transport}
                  onChange={(e) => setTransport(e.target.value as TCeAvMcpTransport)}
                >
                  <option value="streamable-http">Streamable HTTP</option>
                  <option value="sse">SSE</option>
                </select>
                <Input
                  placeholder="Allowed tools (comma-separated, empty allows all)"
                  value={allowedTools}
                  onChange={(e) => setAllowedTools(e.target.value)}
                />
              </>
            )}
            <Button
              type="button"
              variant="accent"
              disabled={!name.trim() || !secret.trim() || createCred.isPending}
              onClick={async () => {
                await createCred.mutateAsync({
                  name: name.trim(),
                  slug: slug.trim() || name.trim().toLowerCase().replace(/\s+/g, "-"),
                  authType: "bearer_token",
                  payload: { token: secret },
                  baseUrl: baseUrl.trim() || undefined,
                  ...(isMcp && {
                    serviceType: "mcp" as const,
                    transport,
                    allowedTools: allowedTools
                      .split(",")
                      .map((tool) => tool.trim())
                      .filter(Boolean)
                  })
                });
                setName("");
                setSlug("");
                setSecret("");
                toast.success("Agent Vault credential vaulted.");
              }}
            >
              Vault Credential
            </Button>
          </div>
          {credentials.map((c) => (
            <div key={c.id} style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
              <span>
                {c.name} ({c.slug}) — {c.authType}
                {c.serviceType === "mcp" ? " · MCP" : ""}
              </span>
              <div style={{ display: "flex", gap: 8 }}>
                {c.serviceType === "mcp" && (
                  <CeAvAllowedToolsEditor
                    key={`${c.id}-${(c.allowedTools ?? []).join(",")}`}
                    initial={c.allowedTools}
                    disabled={updateCred.isPending}
                    onSave={async (tools) => {
                      await updateCred.mutateAsync({ id: c.id, allowedTools: tools });
                      toast.success("Allowed tools updated.");
                    }}
                  />
                )}
                <Button
                  type="button"
                  size="sm"
                  variant="destructive"
                  onClick={async () => {
                    await deleteCred.mutateAsync(c.id);
                  }}
                >
                  Delete
                </Button>
              </div>
            </div>
          ))}
        </Stack>
      </SettingsCard>
    </Stack>
  );
};
