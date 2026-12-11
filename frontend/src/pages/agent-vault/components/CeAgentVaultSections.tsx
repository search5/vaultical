import { useState } from "react";
import { useTranslation } from "react-i18next";

import { createNotification } from "@app/components/notifications";
import {
  Alert,
  AlertDescription,
  AlertTitle,
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Input
} from "@app/components/v3";
import { apiRequest } from "@app/config/request";
import { useProject } from "@app/context";
import {
  TCeAvAuthType,
  TCeAvMcpTransport,
  TCeAvServiceType,
  useCeAvAccessBundles,
  useCeAvCredentials,
  useCeAvDelegations,
  useCeAvHooks,
  useCeAvOAuthConnections,
  useCeAvProxyCa,
  useCeAvQuotas,
  useCeAvSessionLogs,
  useCeAvSessionLogStorage,
  useCeAvSessions,
  useCeAvSkills,
  useCeAvUsageSummary,
  useCeAvVariables,
  useCreateCeAvAccessBundle,
  useCreateCeAvCredential,
  useCreateCeAvDelegation,
  useCreateCeAvHook,
  useCreateCeAvOAuthConnection,
  useCreateCeAvSession,
  useCreateCeAvSkill,
  useDeleteCeAvAccessBundle,
  useDeleteCeAvCredential,
  useUpdateCeAvCredential,
  useDeleteCeAvHook,
  useDeleteCeAvOAuthConnection,
  useDeleteCeAvSkill,
  useDeleteCeAvVariable,
  useGenerateCeAvProxyCa,
  useRevokeCeAvDelegation,
  useRevokeCeAvSession,
  useTestCeAvSessionLogStorage,
  useUpsertCeAvPersonalValue,
  useUpsertCeAvQuota,
  useUpsertCeAvSessionLogStorage,
  useUpsertCeAvVariable
} from "@app/hooks/api/agentVaultCe";

const parseTools = (raw: string) =>
  raw
    .split(",")
    .map((tool) => tool.trim())
    .filter(Boolean);

const CeAvAllowedToolsEditor = ({
  initial,
  isPending,
  onSave
}: {
  initial: string[] | null;
  isPending: boolean;
  onSave: (tools: string[] | null) => Promise<void>;
}) => {
  const [value, setValue] = useState((initial ?? []).join(", "));
  return (
    <div className="flex items-center gap-1" data-testid="ce-av-cred-tools-editor">
      <Input
        aria-label="Allowed tools"
        placeholder="Allowed tools (empty allows all)"
        value={value}
        onChange={(e) => setValue(e.target.value)}
      />
      <Button
        type="button"
        size="xs"
        variant="outline"
        isPending={isPending}
        onClick={() => {
          const tools = parseTools(value);
          onSave(tools.length > 0 ? tools : null);
        }}
      >
        Save tools
      </Button>
    </div>
  );
};

export const CeAvServicesSection = () => {
  const { t } = useTranslation();
  const { currentProject } = useProject();
  const projectId = currentProject?.id ?? "";
  const { data: credentials = [] } = useCeAvCredentials(projectId);
  const { data: oauthConnections = [] } = useCeAvOAuthConnections(projectId);
  const createCred = useCreateCeAvCredential(projectId);
  const deleteCred = useDeleteCeAvCredential(projectId);
  const updateCred = useUpdateCeAvCredential(projectId);
  const upsertPersonal = useUpsertCeAvPersonalValue(projectId);
  const createOAuth = useCreateCeAvOAuthConnection(projectId);
  const deleteOAuth = useDeleteCeAvOAuthConnection(projectId);

  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [authType, setAuthType] = useState<TCeAvAuthType>("bearer_token");
  const [secretValue, setSecretValue] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [allowedHosts, setAllowedHosts] = useState("");
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [serviceType, setServiceType] = useState<TCeAvServiceType>("http");
  const [transport, setTransport] = useState<TCeAvMcpTransport>("streamable-http");
  const [allowedTools, setAllowedTools] = useState("");
  const isMcp = serviceType === "mcp";

  const [personalCredId, setPersonalCredId] = useState("");
  const [personalToken, setPersonalToken] = useState("");

  const [oauthName, setOauthName] = useState("");
  const [oauthProvider, setOauthProvider] = useState("custom");
  const [oauthClientId, setOauthClientId] = useState("");
  const [oauthClientSecret, setOauthClientSecret] = useState("");
  const [oauthAuthorizeUrl, setOauthAuthorizeUrl] = useState("");
  const [oauthTokenUrl, setOauthTokenUrl] = useState("");
  const [oauthCredId, setOauthCredId] = useState("");
  const [oauthAuthUrl, setOauthAuthUrl] = useState<string | null>(null);

  const handleCreate = async () => {
    const payload =
      authType === "api_key_header"
        ? { apiKey: secretValue, headerName: "X-API-Key" }
        : { token: secretValue };
    await createCred.mutateAsync({
      name: name.trim(),
      slug: slug.trim() || name.trim().toLowerCase().replace(/\s+/g, "-"),
      authType,
      payload,
      baseUrl: baseUrl.trim() || undefined,
      ...(isMcp
        ? {
            serviceType,
            transport,
            allowedTools: allowedTools
              .split(",")
              .map((tool) => tool.trim())
              .filter(Boolean)
          }
        : {
            allowedHosts: allowedHosts
              .split(",")
              .map((h) => h.trim())
              .filter(Boolean),
            allowedMethods: ["GET", "POST", "PUT", "PATCH"],
            allowedPathPatterns: ["/*"]
          }),
      allowPrivateNetwork: allowPrivate
    });
    setName("");
    setSlug("");
    setSecretValue("");
    createNotification({
      text: t("ce.agentVault.credentialCreated", {
        defaultValue: "Agent Vault credential vaulted with KMS."
      }),
      type: "success"
    });
  };

  return (
    <Card className="mt-6" data-testid="ce-av-services-section">
      <CardHeader>
        <CardTitle>
          {t("ce.agentVault.servicesTitle", { defaultValue: "CE Agent Vault Credentials & SSRF Policy" })}
        </CardTitle>
        <CardDescription>
          {t("ce.agentVault.servicesDesc", {
            defaultValue:
              "Store API keys with KMS encryption and strict host/method/SSRF policies. Plaintext is never exposed to agents."
          })}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="grid grid-cols-1 gap-2 md:grid-cols-3">
          <Input
            placeholder="Credential name (e.g. OpenAI Prod)"
            value={name}
            onChange={(e) => setName(e.target.value)}
            data-testid="ce-av-cred-name"
          />
          <Input
            placeholder="Slug (e.g. openai-prod)"
            value={slug}
            onChange={(e) => setSlug(e.target.value)}
            data-testid="ce-av-cred-slug"
          />
          <select
            aria-label="Auth Type"
            className="rounded-md border border-border bg-mineshaft-800 px-2 py-1.5 text-sm"
            value={authType}
            onChange={(e) => setAuthType(e.target.value as TCeAvAuthType)}
            data-testid="ce-av-cred-authtype"
          >
            <option value="bearer_token">Bearer Token</option>
            <option value="api_key_header">API Key Header</option>
            <option value="basic_auth">Basic Auth</option>
            <option value="query_param">Query Param</option>
            <option value="custom_headers">Custom Headers</option>
            <option value="oauth2_client_credentials">OAuth 2.0 Client Credentials</option>
          </select>
          <Input
            type="password"
            placeholder="Secret token / API key"
            value={secretValue}
            onChange={(e) => setSecretValue(e.target.value)}
            data-testid="ce-av-cred-secret"
          />
          <select
            aria-label="Service Type"
            className="rounded-md border border-border bg-mineshaft-800 px-2 py-1.5 text-sm"
            value={serviceType}
            onChange={(e) => setServiceType(e.target.value as TCeAvServiceType)}
            data-testid="ce-av-cred-servicetype"
          >
            <option value="http">HTTP API</option>
            <option value="mcp">MCP server</option>
          </select>
          <Input
            placeholder={
              isMcp ? "MCP server URL (https://mcp.example.com/mcp)" : "Base URL (e.g. https://api.openai.com)"
            }
            value={baseUrl}
            onChange={(e) => setBaseUrl(e.target.value)}
            data-testid="ce-av-cred-baseurl"
          />
          {isMcp ? (
            <>
              <select
                aria-label="Transport"
                className="rounded-md border border-border bg-mineshaft-800 px-2 py-1.5 text-sm"
                value={transport}
                onChange={(e) => setTransport(e.target.value as TCeAvMcpTransport)}
                data-testid="ce-av-cred-transport"
              >
                <option value="streamable-http">Streamable HTTP</option>
                <option value="sse">SSE</option>
              </select>
              <Input
                placeholder="Allowed tools (comma-separated, empty allows all)"
                value={allowedTools}
                onChange={(e) => setAllowedTools(e.target.value)}
                data-testid="ce-av-cred-allowed-tools"
              />
            </>
          ) : (
            <Input
              placeholder="Allowed hosts (comma-separated)"
              value={allowedHosts}
              onChange={(e) => setAllowedHosts(e.target.value)}
              data-testid="ce-av-cred-hosts"
            />
          )}
        </div>
        <div className="flex items-center justify-between gap-2">
          <label
            htmlFor="ce-av-allow-private-checkbox"
            className="flex items-center gap-2 text-xs text-muted"
          >
            <input
              id="ce-av-allow-private-checkbox"
              type="checkbox"
              checked={allowPrivate}
              onChange={(e) => setAllowPrivate(e.target.checked)}
              data-testid="ce-av-cred-allow-private"
            />
            Allow Private Network (explicit SSRF override for internal services)
          </label>
          <Button
            type="button"
            size="sm"
            variant="project"
            isDisabled={!name.trim() || !secretValue.trim() || createCred.isPending}
            data-testid="ce-av-cred-create-btn"
            onClick={handleCreate}
          >
            Vault Credential
          </Button>
        </div>

        <div className="flex flex-col gap-1.5" data-testid="ce-av-cred-list">
          {credentials.map((c) => (
            <div
              key={c.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded border border-border px-3 py-2 text-xs"
            >
              <div className="flex items-center gap-2">
                <span className="font-medium">{c.name}</span>
                <Badge variant="neutral">{c.slug}</Badge>
                <Badge variant="neutral">{c.authType}</Badge>
                <span className="font-mono text-muted">{c.baseUrl || c.allowedHosts.join(",")}</span>
              </div>
              <div className="flex items-center gap-2">
                {c.serviceType === "mcp" && (
                  <CeAvAllowedToolsEditor
                    key={`${c.id}-${(c.allowedTools ?? []).join(",")}`}
                    initial={c.allowedTools}
                    isPending={updateCred.isPending}
                    onSave={async (tools) => {
                      await updateCred.mutateAsync({ id: c.id, allowedTools: tools });
                      createNotification({ text: "Allowed tools updated.", type: "success" });
                    }}
                  />
                )}
                <Button
                  type="button"
                  size="xs"
                  variant="danger"
                  onClick={() => deleteCred.mutate(c.id)}
                >
                  Delete
                </Button>
              </div>
            </div>
          ))}
        </div>

        <div className="mt-2 rounded border border-border p-3" data-testid="ce-av-personal-value-box">
          <div className="mb-2 text-xs font-medium">
            {t("ce.agentVault.personalOverrideTitle", {
              defaultValue: "Personal Credential Override (Per-User)"
            })}
          </div>
          <div className="flex flex-wrap gap-2">
            <select
              aria-label="Personal Override Credential"
              className="rounded-md border border-border bg-mineshaft-800 px-2 py-1.5 text-xs"
              value={personalCredId || credentials[0]?.id || ""}
              onChange={(e) => setPersonalCredId(e.target.value)}
              data-testid="ce-av-personal-cred-select"
            >
              {credentials.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.slug})
                </option>
              ))}
            </select>
            <Input
              type="password"
              placeholder="Personal token / password override"
              value={personalToken}
              onChange={(e) => setPersonalToken(e.target.value)}
              className="w-64"
              data-testid="ce-av-personal-token-input"
            />
            <Button
              type="button"
              size="xs"
              variant="project"
              isDisabled={!(personalCredId || credentials[0]?.id) || !personalToken.trim()}
              data-testid="ce-av-personal-save-btn"
              onClick={async () => {
                const targetCredId = personalCredId || credentials[0]?.id;
                if (!targetCredId) return;
                await upsertPersonal.mutateAsync({
                  credentialId: targetCredId,
                  payload: { token: personalToken }
                });
                setPersonalToken("");
                createNotification({ text: "Personal credential value saved.", type: "success" });
              }}
            >
              Save Personal Value
            </Button>
          </div>
        </div>

        <div className="mt-2 rounded border border-border p-3" data-testid="ce-av-oauth-box">
          <div className="mb-2 text-xs font-medium">
            {t("ce.agentVault.oauthTitle", { defaultValue: "3-Legged OAuth Connections" })}
          </div>
          <div className="grid grid-cols-1 gap-2 md:grid-cols-3">
            <Input
              placeholder="Connection name"
              value={oauthName}
              onChange={(e) => setOauthName(e.target.value)}
              data-testid="ce-av-oauth-name"
            />
            <Input
              placeholder="Provider (e.g. github, google, custom)"
              value={oauthProvider}
              onChange={(e) => setOauthProvider(e.target.value)}
            />
            <select
              aria-label="Linked Credential"
              className="rounded-md border border-border bg-mineshaft-800 px-2 py-1.5 text-xs"
              value={oauthCredId}
              onChange={(e) => setOauthCredId(e.target.value)}
            >
              <option value="">Optional: Link to Credential</option>
              {credentials.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.slug})
                </option>
              ))}
            </select>
            <Input
              placeholder="Client ID"
              value={oauthClientId}
              onChange={(e) => setOauthClientId(e.target.value)}
              data-testid="ce-av-oauth-client-id"
            />
            <Input
              type="password"
              placeholder="Client Secret"
              value={oauthClientSecret}
              onChange={(e) => setOauthClientSecret(e.target.value)}
              data-testid="ce-av-oauth-client-secret"
            />
            <Input
              placeholder="Authorize URL"
              value={oauthAuthorizeUrl}
              onChange={(e) => setOauthAuthorizeUrl(e.target.value)}
            />
            <Input
              placeholder="Token URL"
              value={oauthTokenUrl}
              onChange={(e) => setOauthTokenUrl(e.target.value)}
            />
            <Button
              type="button"
              size="xs"
              variant="project"
              isDisabled={
                !oauthName.trim() ||
                !oauthClientId.trim() ||
                !oauthClientSecret.trim() ||
                !oauthAuthorizeUrl.trim() ||
                !oauthTokenUrl.trim()
              }
              data-testid="ce-av-oauth-create-btn"
              onClick={async () => {
                await createOAuth.mutateAsync({
                  name: oauthName.trim(),
                  provider: oauthProvider.trim() || "custom",
                  clientId: oauthClientId.trim(),
                  clientSecret: oauthClientSecret.trim(),
                  authorizeUrl: oauthAuthorizeUrl.trim(),
                  tokenUrl: oauthTokenUrl.trim(),
                  credentialId: oauthCredId || null
                });
                setOauthName("");
                setOauthClientId("");
                setOauthClientSecret("");
                createNotification({ text: "OAuth connection saved.", type: "success" });
              }}
            >
              Add OAuth Connection
            </Button>
          </div>
          {oauthConnections.length > 0 && (
            <div className="mt-2 flex flex-col gap-1" data-testid="ce-av-oauth-list">
              {oauthConnections.map((oc) => (
                <div
                  key={oc.id}
                  className="flex items-center justify-between rounded border border-border px-2 py-1 text-xs"
                >
                  <span>
                    {oc.name} <Badge variant="neutral">{oc.provider}</Badge>
                  </span>
                  <div className="flex items-center gap-1.5">
                    <Button
                      type="button"
                      size="xs"
                      variant="outline"
                      data-testid={`ce-av-oauth-authorize-${oc.id}`}
                      onClick={async () => {
                        const redirectUri = `${window.location.origin}/api/v1/ce/agent-vault/oauth/callback`;
                        const { data } = await apiRequest.get<{ authorizeUrl: string }>(
                          `/api/v1/ce/agent-vault/projects/${projectId}/oauth-connections/${oc.id}/authorize`,
                          { params: { redirectUri } }
                        );
                        setOauthAuthUrl(data.authorizeUrl);
                      }}
                    >
                      {t("ce.agentVault.oauthAuthorize", { defaultValue: "Authorize" })}
                    </Button>
                    <Button
                      type="button"
                      size="xs"
                      variant="danger"
                      onClick={() => deleteOAuth.mutate(oc.id)}
                    >
                      Delete
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
          {oauthAuthUrl && (
            <div
              className="mt-2 rounded border border-border bg-mineshaft-900 p-2 font-mono text-xs break-all"
              data-testid="ce-av-oauth-authorize-url"
            >
              Authorize URL:{" "}
              <a href={oauthAuthUrl} target="_blank" rel="noreferrer" className="underline">
                {oauthAuthUrl}
              </a>
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
};

export const CeAvBundlesSection = () => {
  const { t } = useTranslation();
  const { currentProject } = useProject();
  const projectId = currentProject?.id ?? "";
  const { data: credentials = [] } = useCeAvCredentials(projectId);
  const { data: bundles = [] } = useCeAvAccessBundles(projectId);
  const createBundle = useCreateCeAvAccessBundle(projectId);
  const deleteBundle = useDeleteCeAvAccessBundle(projectId);

  const [name, setName] = useState("");
  const [desc, setDesc] = useState("");
  const [selectedCredId, setSelectedCredId] = useState("");

  return (
    <Card className="mt-6" data-testid="ce-av-bundles-section">
      <CardHeader>
        <CardTitle>
          {t("ce.agentVault.bundlesTitle", { defaultValue: "CE Agent Vault Access Bundles" })}
        </CardTitle>
        <CardDescription>
          {t("ce.agentVault.bundlesDesc", {
            defaultValue:
              "Group credentials and endpoint rules into reusable bundles for AI agent sessions."
          })}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="flex flex-wrap gap-2">
          <Input
            placeholder="Bundle name (e.g. LLM + GitHub)"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="w-56"
            data-testid="ce-av-bundle-name"
          />
          <Input
            placeholder="Description"
            value={desc}
            onChange={(e) => setDesc(e.target.value)}
            className="w-56"
          />
          <select
            aria-label="Bundle Credential"
            className="rounded-md border border-border bg-mineshaft-800 px-2 py-1.5 text-sm"
            value={selectedCredId || credentials[0]?.id || ""}
            onChange={(e) => setSelectedCredId(e.target.value)}
            data-testid="ce-av-bundle-cred"
          >
            {credentials.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name} ({c.slug})
              </option>
            ))}
          </select>
          <Button
            type="button"
            size="sm"
            variant="project"
            isDisabled={!name.trim() || !(selectedCredId || credentials[0]?.id)}
            data-testid="ce-av-bundle-create-btn"
            onClick={async () => {
              const credId = selectedCredId || credentials[0]?.id;
              if (!credId) return;
              await createBundle.mutateAsync({
                name: name.trim(),
                description: desc.trim() || undefined,
                rules: [{ credentialId: credId, methods: ["GET", "POST"], pathPatterns: ["/*"] }]
              });
              setName("");
              setDesc("");
              createNotification({ text: "Access bundle created.", type: "success" });
            }}
          >
            Create Bundle
          </Button>
        </div>
        <div className="flex flex-col gap-1.5" data-testid="ce-av-bundle-list">
          {bundles.map((b) => (
            <div
              key={b.id}
              className="flex items-center justify-between rounded border border-border px-3 py-2 text-xs"
            >
              <div>
                <span className="font-medium">{b.name}</span>{" "}
                <Badge variant="neutral">{b.rules.length} rule(s)</Badge>
              </div>
              <Button
                type="button"
                size="xs"
                variant="danger"
                onClick={() => deleteBundle.mutate(b.id)}
              >
                Delete
              </Button>
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
};

export const CeAvSessionsSection = () => {
  const { t } = useTranslation();
  const { currentProject } = useProject();
  const projectId = currentProject?.id ?? "";
  const { data: sessions = [] } = useCeAvSessions(projectId);
  const { data: bundles = [] } = useCeAvAccessBundles(projectId);
  const { data: credentials = [] } = useCeAvCredentials(projectId);
  const createSession = useCreateCeAvSession(projectId);
  const revokeSession = useRevokeCeAvSession(projectId);

  const [name, setName] = useState("Coding Agent Session");
  const [ttl, setTtl] = useState("60");
  const [bundleId, setBundleId] = useState("");
  const [issuedToken, setIssuedToken] = useState<string | null>(null);

  const [consoleToken, setConsoleToken] = useState("");
  const [consoleCredSlug, setConsoleCredSlug] = useState("");
  const [consoleMethod, setConsoleMethod] = useState("POST");
  const [consolePath, setConsolePath] = useState("/v1/chat/completions");
  const [consoleBody, setConsoleBody] = useState('{"prompt":"hello"}');
  const [consoleResult, setConsoleResult] = useState<string | null>(null);
  const [consoleRunning, setConsoleRunning] = useState(false);

  return (
    <Card className="mt-6" data-testid="ce-av-sessions-section">
      <CardHeader>
        <CardTitle>
          {t("ce.agentVault.sessionsTitle", {
            defaultValue: "CE Agent Vault Sessions & Short-Lived Tokens"
          })}
        </CardTitle>
        <CardDescription>
          {t("ce.agentVault.sessionsDesc", {
            defaultValue:
              "Issue short-lived av_sess_ tokens for AI agents. Tokens are shown once and hashed with SHA-256."
          })}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="flex flex-wrap gap-2">
          <Input
            placeholder="Session name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="w-56"
            data-testid="ce-av-sess-name"
          />
          <Input
            placeholder="TTL (min)"
            value={ttl}
            onChange={(e) => setTtl(e.target.value)}
            className="w-24"
          />
          <select
            aria-label="Scope Bundle"
            className="rounded-md border border-border bg-mineshaft-800 px-2 py-1.5 text-sm"
            value={bundleId}
            onChange={(e) => setBundleId(e.target.value)}
          >
            <option value="">All Project Credentials</option>
            {bundles.map((b) => (
              <option key={b.id} value={b.id}>
                Bundle: {b.name}
              </option>
            ))}
          </select>
          <Button
            type="button"
            size="sm"
            variant="project"
            data-testid="ce-av-sess-create-btn"
            onClick={async () => {
              const res = await createSession.mutateAsync({
                name: name.trim() || "Agent Session",
                ttlMinutes: Number.parseInt(ttl, 10) || 60,
                bundleIds: bundleId ? [bundleId] : []
              });
              setIssuedToken(res.token);
              setConsoleToken(res.token);
              createNotification({ text: "Agent session token issued.", type: "success" });
            }}
          >
            Issue Session Token
          </Button>
        </div>

        {issuedToken && (
          <Alert variant="info" data-testid="ce-av-issued-token-banner">
            <AlertTitle>One-Time Agent Session Token</AlertTitle>
            <AlertDescription className="font-mono text-xs break-all" data-testid="ce-av-issued-token-value">
              {issuedToken}
            </AlertDescription>
          </Alert>
        )}

        <div className="flex flex-col gap-1.5" data-testid="ce-av-sess-list">
          {sessions.map((s) => (
            <div
              key={s.id}
              className="flex items-center justify-between rounded border border-border px-3 py-2 text-xs"
            >
              <div className="flex items-center gap-2">
                <span className="font-medium">{s.name}</span>
                <Badge variant={s.revokedAt ? "danger" : "success"}>
                  {s.revokedAt ? "revoked" : "active"}
                </Badge>
                <span className="font-mono text-muted">{s.tokenPrefix}...</span>
              </div>
              {!s.revokedAt && (
                <Button
                  type="button"
                  size="xs"
                  variant="danger"
                  onClick={() => revokeSession.mutate(s.id)}
                >
                  Revoke
                </Button>
              )}
            </div>
          ))}
        </div>

        <div className="mt-2 rounded border border-border p-3" data-testid="ce-av-live-console">
          <div className="mb-2 text-xs font-medium">
            {t("ce.agentVault.liveConsoleTitle", { defaultValue: "Live Broker Test Console" })}
          </div>
          <div className="grid grid-cols-1 gap-2 md:grid-cols-4">
            <Input
              placeholder="Session token (av_sess_...)"
              value={consoleToken}
              onChange={(e) => setConsoleToken(e.target.value)}
              data-testid="ce-av-console-token"
            />
            <select
              aria-label="Console Credential"
              className="rounded-md border border-border bg-mineshaft-800 px-2 py-1.5 text-xs"
              value={consoleCredSlug || credentials[0]?.slug || ""}
              onChange={(e) => setConsoleCredSlug(e.target.value)}
              data-testid="ce-av-console-cred"
            >
              {credentials.map((c) => (
                <option key={c.id} value={c.slug}>
                  {c.name} ({c.slug})
                </option>
              ))}
            </select>
            <select
              aria-label="Console Method"
              className="rounded-md border border-border bg-mineshaft-800 px-2 py-1.5 text-xs"
              value={consoleMethod}
              onChange={(e) => setConsoleMethod(e.target.value)}
            >
              <option value="GET">GET</option>
              <option value="POST">POST</option>
              <option value="PUT">PUT</option>
              <option value="PATCH">PATCH</option>
              <option value="DELETE">DELETE</option>
            </select>
            <Input
              placeholder="/v1/chat/completions"
              value={consolePath}
              onChange={(e) => setConsolePath(e.target.value)}
              data-testid="ce-av-console-path"
            />
          </div>
          <div className="mt-2 flex gap-2">
            <Input
              placeholder='Request body JSON (e.g. {"prompt":"hi"})'
              value={consoleBody}
              onChange={(e) => setConsoleBody(e.target.value)}
              data-testid="ce-av-console-body"
            />
            <Button
              type="button"
              size="xs"
              variant="project"
              isDisabled={
                consoleRunning || !consoleToken.trim() || !(consoleCredSlug || credentials[0]?.slug)
              }
              data-testid="ce-av-console-run-btn"
              onClick={async () => {
                setConsoleRunning(true);
                try {
                  const slugToUse = consoleCredSlug || credentials[0]?.slug;
                  const resp = await fetch("/api/v4/ce/agent-vault/proxy/execute", {
                    method: "POST",
                    headers: {
                      Authorization: `Bearer ${consoleToken.trim()}`,
                      "Content-Type": "application/json"
                    },
                    body: JSON.stringify({
                      credentialSlug: slugToUse,
                      method: consoleMethod,
                      path: consolePath,
                      body: consoleMethod === "GET" ? undefined : consoleBody
                    })
                  });
                  const text = await resp.text();
                  setConsoleResult(`HTTP ${resp.status}\n${text}`);
                } finally {
                  setConsoleRunning(false);
                }
              }}
            >
              {t("ce.agentVault.liveConsoleRun", { defaultValue: "Run Brokered Call" })}
            </Button>
          </div>
          {consoleResult && (
            <pre
              className="mt-2 max-h-40 overflow-auto rounded border border-border bg-mineshaft-900 p-2 font-mono text-xs"
              data-testid="ce-av-console-output"
            >
              {consoleResult}
            </pre>
          )}
        </div>
      </CardContent>
    </Card>
  );
};

export const CeAvSkillsSection = () => {
  const { t } = useTranslation();
  const { currentProject } = useProject();
  const projectId = currentProject?.id ?? "";
  const { data: credentials = [] } = useCeAvCredentials(projectId);
  const { data: skills = [] } = useCeAvSkills(projectId);
  const createSkill = useCreateCeAvSkill(projectId);
  const deleteSkill = useDeleteCeAvSkill(projectId);
  const [name, setName] = useState("");
  const [credentialId, setCredentialId] = useState("");
  const [pathTemplate, setPathTemplate] = useState("/v1/chat/completions");
  const [riskLevel, setRiskLevel] = useState<"low" | "medium" | "high">("low");

  return (
    <Card className="mt-6" data-testid="ce-av-skills-section">
      <CardHeader>
        <CardTitle>
          {t("ce.agentVault.skillsTitle", { defaultValue: "CE Agent Vault Skills Registry" })}
        </CardTitle>
        <CardDescription>
          {t("ce.agentVault.skillsDesc", {
            defaultValue:
              "Define callable agent tools with credential-backed password/variable injection."
          })}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="flex flex-wrap gap-2">
          <Input
            placeholder="Skill name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="w-48"
            data-testid="ce-av-skill-name"
          />
          <select
            aria-label="Skill Credential"
            className="rounded-md border border-border bg-mineshaft-800 px-2 py-1.5 text-sm"
            value={credentialId}
            onChange={(e) => setCredentialId(e.target.value)}
            data-testid="ce-av-skill-cred"
          >
            <option value="">No Linked Credential</option>
            {credentials.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name} ({c.slug})
              </option>
            ))}
          </select>
          <Input
            placeholder="Path template"
            value={pathTemplate}
            onChange={(e) => setPathTemplate(e.target.value)}
            className="w-56"
          />
          <select
            aria-label="Risk Level"
            className="rounded-md border border-border bg-mineshaft-800 px-2 py-1.5 text-sm"
            value={riskLevel}
            onChange={(e) => setRiskLevel(e.target.value as "low" | "medium" | "high")}
          >
            <option value="low">low</option>
            <option value="medium">medium</option>
            <option value="high">high</option>
          </select>
          <Button
            type="button"
            size="sm"
            variant="project"
            isDisabled={!name.trim()}
            data-testid="ce-av-skill-create-btn"
            onClick={async () => {
              await createSkill.mutateAsync({
                name: name.trim(),
                credentialId: credentialId || null,
                method: "POST",
                pathTemplate,
                riskLevel
              });
              setName("");
            }}
          >
            Register Skill
          </Button>
        </div>
        <div className="flex flex-col gap-1.5" data-testid="ce-av-skill-list">
          {skills.map((sk) => (
            <div
              key={sk.id}
              className="flex items-center justify-between rounded border border-border px-3 py-2 text-xs"
            >
              <div className="flex items-center gap-2">
                <span className="font-medium">{sk.name}</span>
                <Badge variant="neutral">{sk.method}</Badge>
                <span className="font-mono text-muted">{sk.pathTemplate}</span>
                <Badge variant={sk.riskLevel === "high" ? "danger" : "neutral"}>
                  {sk.riskLevel}
                </Badge>
              </div>
              <Button
                type="button"
                size="xs"
                variant="danger"
                onClick={() => deleteSkill.mutate(sk.id)}
              >
                Delete
              </Button>
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
};

export const CeAvHooksSection = () => {
  const { t } = useTranslation();
  const { currentProject } = useProject();
  const projectId = currentProject?.id ?? "";
  const { data: hooks = [] } = useCeAvHooks(projectId);
  const createHook = useCreateCeAvHook(projectId);
  const deleteHook = useDeleteCeAvHook(projectId);
  const [name, setName] = useState("");
  const [stage, setStage] = useState<"pre" | "post">("pre");
  const [hookType, setHookType] = useState<"pii_redact" | "regex_block" | "webhook" | "approval">(
    "pii_redact"
  );
  const [pattern, setPattern] = useState("");

  return (
    <Card className="mt-6" data-testid="ce-av-hooks-section">
      <CardHeader>
        <CardTitle>
          {t("ce.agentVault.hooksTitle", { defaultValue: "CE Agent Vault Guardrail Hooks" })}
        </CardTitle>
        <CardDescription>
          {t("ce.agentVault.hooksDesc", {
            defaultValue:
              "Real-time pre/post hooks for PII scrubbing, regex blocking, external webhooks, and approval gates."
          })}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="flex flex-wrap gap-2">
          <Input
            placeholder="Hook name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="w-48"
            data-testid="ce-av-hook-name"
          />
          <select
            aria-label="Stage"
            className="rounded-md border border-border bg-mineshaft-800 px-2 py-1.5 text-sm"
            value={stage}
            onChange={(e) => setStage(e.target.value as "pre" | "post")}
            data-testid="ce-av-hook-stage"
          >
            <option value="pre">pre-request</option>
            <option value="post">post-response</option>
          </select>
          <select
            aria-label="Hook Type"
            className="rounded-md border border-border bg-mineshaft-800 px-2 py-1.5 text-sm"
            value={hookType}
            onChange={(e) =>
              setHookType(e.target.value as "pii_redact" | "regex_block" | "webhook" | "approval")
            }
            data-testid="ce-av-hook-type"
          >
            <option value="pii_redact">PII Redact</option>
            <option value="regex_block">Regex Block</option>
            <option value="webhook">External Webhook</option>
            <option value="approval">Approval Gate</option>
          </select>
          {(hookType === "regex_block" || hookType === "webhook") && (
            <Input
              placeholder={hookType === "webhook" ? "Webhook URL (https://...)" : "Regex pattern"}
              value={pattern}
              onChange={(e) => setPattern(e.target.value)}
              className="w-56"
              data-testid="ce-av-hook-pattern"
            />
          )}
          <Button
            type="button"
            size="sm"
            variant="project"
            isDisabled={!name.trim()}
            data-testid="ce-av-hook-create-btn"
            onClick={async () => {
              let config: Record<string, unknown> = {};
              if (hookType === "regex_block") config = { pattern };
              else if (hookType === "webhook") config = { url: pattern };
              await createHook.mutateAsync({
                name: name.trim(),
                stage,
                hookType,
                config
              });
              setName("");
              setPattern("");
            }}
          >
            Add Hook
          </Button>
        </div>
        <div className="flex flex-col gap-1.5" data-testid="ce-av-hook-list">
          {hooks.map((h) => (
            <div
              key={h.id}
              className="flex items-center justify-between rounded border border-border px-3 py-2 text-xs"
            >
              <div className="flex items-center gap-2">
                <span className="font-medium">{h.name}</span>
                <Badge variant="neutral">{h.stage}</Badge>
                <Badge variant="neutral">{h.hookType}</Badge>
              </div>
              <Button
                type="button"
                size="xs"
                variant="danger"
                onClick={() => deleteHook.mutate(h.id)}
              >
                Delete
              </Button>
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
};

export const CeAvVariablesSection = () => {
  const { t } = useTranslation();
  const { currentProject } = useProject();
  const projectId = currentProject?.id ?? "";
  const { data: vars = [] } = useCeAvVariables(projectId);
  const upsertVar = useUpsertCeAvVariable(projectId);
  const deleteVar = useDeleteCeAvVariable(projectId);
  const [key, setKey] = useState("");
  const [value, setValue] = useState("");

  return (
    <Card className="mt-6" data-testid="ce-av-variables-section">
      <CardHeader>
        <CardTitle>
          {t("ce.agentVault.variablesTitle", { defaultValue: "CE Agent Vault Variables" })}
        </CardTitle>
        <CardDescription>
          {t("ce.agentVault.variablesDesc", {
            defaultValue: "Non-secret runtime configuration values shared with agents."
          })}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="flex gap-2">
          <Input
            placeholder="KEY (e.g. DEFAULT_MODEL)"
            value={key}
            onChange={(e) => setKey(e.target.value)}
            className="w-56"
            data-testid="ce-av-var-key"
          />
          <Input
            placeholder="Value (e.g. gpt-4o)"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            className="w-56"
            data-testid="ce-av-var-value"
          />
          <Button
            type="button"
            size="sm"
            variant="project"
            isDisabled={!key.trim()}
            data-testid="ce-av-var-save-btn"
            onClick={async () => {
              await upsertVar.mutateAsync({ key: key.trim(), value });
              setKey("");
              setValue("");
            }}
          >
            Save Variable
          </Button>
        </div>
        <div className="flex flex-col gap-1.5" data-testid="ce-av-var-list">
          {vars.map((v) => (
            <div
              key={v.id}
              className="flex items-center justify-between rounded border border-border px-3 py-2 font-mono text-xs"
            >
              <span>
                {v.key} = {v.value}
              </span>
              <Button
                type="button"
                size="xs"
                variant="danger"
                onClick={() => deleteVar.mutate(v.id)}
              >
                Delete
              </Button>
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
};

export const CeAvProxiesSection = () => {
  const { t } = useTranslation();
  const { currentProject } = useProject();
  const projectId = currentProject?.id ?? "";
  const { data: proxyCa } = useCeAvProxyCa(projectId);
  const generateCa = useGenerateCeAvProxyCa(projectId);

  return (
    <Card className="mt-6" data-testid="ce-av-proxies-section">
      <CardHeader className="flex flex-row items-center justify-between">
        <div>
          <CardTitle>
            {t("ce.agentVault.proxiesTitle", {
              defaultValue: "CE Agent Vault Proxy CA & Local CLI Proxy"
            })}
          </CardTitle>
          <CardDescription>
            {t("ce.agentVault.proxiesDesc", {
              defaultValue:
                "Issue project Proxy CA PEM for HTTPS forward proxy and connect agents via agent-vault-ce-cli serve."
            })}
          </CardDescription>
        </div>
        <Button
          type="button"
          size="sm"
          variant="project"
          isPending={generateCa.isPending}
          data-testid="ce-av-generate-ca-btn"
          onClick={() => generateCa.mutate(undefined)}
        >
          Generate Proxy CA
        </Button>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-xs">
        {proxyCa && (
          <>
            <div className="flex justify-end">
              <Button
                type="button"
                size="xs"
                variant="outline"
                data-testid="ce-av-download-ca-btn"
                onClick={() => {
                  const blob = new Blob([proxyCa.certificatePem], {
                    type: "application/x-pem-file"
                  });
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement("a");
                  a.href = url;
                  a.download = `infisical-av-proxy-ca-${projectId}.pem`;
                  a.click();
                  URL.revokeObjectURL(url);
                }}
              >
                Download CA .pem
              </Button>
            </div>
            <pre
              className="max-h-40 overflow-auto rounded border border-border bg-mineshaft-900 p-2 font-mono"
              data-testid="ce-av-proxy-ca-pem"
            >
              {proxyCa.certificatePem}
            </pre>
          </>
        )}
        <div className="grid grid-cols-1 gap-2 md:grid-cols-2" data-testid="ce-av-agent-guides">
          <div className="rounded border border-border bg-mineshaft-900 p-2 font-mono">
            <div className="mb-1 text-muted"># Claude Code / Anthropic Agent</div>
            ANTHROPIC_BASE_URL=http://127.0.0.1:18080 ANTHROPIC_API_KEY=brokered claude
          </div>
          <div className="rounded border border-border bg-mineshaft-900 p-2 font-mono">
            <div className="mb-1 text-muted"># Codex / OpenCode / OpenAI SDK</div>
            OPENAI_BASE_URL=http://127.0.0.1:18080 OPENAI_API_KEY=brokered codex
          </div>
          <div className="rounded border border-border bg-mineshaft-900 p-2 font-mono md:col-span-2">
            <div className="mb-1 text-muted"># Local Proxy &amp; MCP Server</div>
            AGENT_VAULT_SESSION_TOKEN=av_sess_... node tools/agent-vault-ce-cli/agent-vault-ce-cli.mjs serve --credential openai-prod --port 18080
          </div>
        </div>
      </CardContent>
    </Card>
  );
};

export const CeAvAuditAndUsageSection = () => {
  const { t } = useTranslation();
  const { currentProject } = useProject();
  const projectId = currentProject?.id ?? "";
  const { data: logs = [] } = useCeAvSessionLogs(projectId);
  const { data: summary } = useCeAvUsageSummary(projectId);
  const { data: quotas = [] } = useCeAvQuotas(projectId);
  const upsertQuota = useUpsertCeAvQuota(projectId);
  const [rpmLimit, setRpmLimit] = useState("60");

  return (
    <Card className="mt-6" data-testid="ce-av-audit-usage-section">
      <CardHeader className="flex flex-row items-center justify-between">
        <div>
          <CardTitle>
            {t("ce.agentVault.auditTitle", {
              defaultValue: "CE Agent Vault Usage, Quotas & Session Audit Logs"
            })}
          </CardTitle>
          <CardDescription>
            {t("ce.agentVault.auditDesc", {
              defaultValue:
                "Real-time LLM token/cost metering, RPM/daily/monthly quotas, and brokered call logs."
            })}
          </CardDescription>
        </div>
        {projectId && (
          <div className="flex items-center gap-2">
            <a
              href={`/api/v1/ce/agent-vault/projects/${projectId}/session-logs?format=csv`}
              target="_blank"
              rel="noreferrer"
              className="rounded border border-border px-3 py-1.5 text-xs hover:bg-mineshaft-700"
              data-testid="ce-av-export-csv-link"
            >
              Export CSV
            </a>
            <a
              href={`/api/v1/ce/agent-vault/projects/${projectId}/session-logs?format=json`}
              target="_blank"
              rel="noreferrer"
              className="rounded border border-border px-3 py-1.5 text-xs hover:bg-mineshaft-700"
              data-testid="ce-av-export-json-link"
            >
              Export JSON
            </a>
          </div>
        )}
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {summary && (
          <div className="grid grid-cols-2 gap-2 md:grid-cols-4" data-testid="ce-av-usage-cards">
            <div className="rounded border border-border p-2.5 text-xs">
              <div className="text-muted">Brokered Requests</div>
              <div className="text-lg font-semibold">{summary.totalRequests}</div>
            </div>
            <div className="rounded border border-border p-2.5 text-xs">
              <div className="text-muted">Total LLM Tokens</div>
              <div className="text-lg font-semibold">{summary.totalTokens}</div>
            </div>
            <div className="rounded border border-border p-2.5 text-xs">
              <div className="text-muted">Prompt / Completion</div>
              <div className="text-sm font-semibold">
                {summary.totalPromptTokens} / {summary.totalCompletionTokens}
              </div>
            </div>
            <div className="rounded border border-border p-2.5 text-xs">
              <div className="text-muted">Estimated Cost (USD)</div>
              <div className="text-lg font-semibold">${summary.estimatedCostUsd.toFixed(4)}</div>
            </div>
          </div>
        )}
        {summary && Object.keys(summary.byModel).length > 0 && (
          <div className="rounded border border-border p-2.5 text-xs" data-testid="ce-av-by-model-table">
            <div className="mb-1.5 font-medium">LLM Usage &amp; Cost Breakdown by Model</div>
            <div className="flex flex-col gap-1 font-mono">
              {Object.entries(summary.byModel).map(([model, stats]) => (
                <div key={model} className="flex items-center justify-between">
                  <span>{model}</span>
                  <span>
                    {stats.requests} reqs · {stats.totalTokens} tokens · $
                    {(stats.costMicroUsd / 1_000_000).toFixed(4)}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}

        <div className="flex items-center gap-2">
          <Input
            placeholder="RPM Limit"
            value={rpmLimit}
            onChange={(e) => setRpmLimit(e.target.value)}
            className="w-32"
            data-testid="ce-av-quota-rpm-input"
          />
          <Button
            type="button"
            size="sm"
            variant="project"
            data-testid="ce-av-quota-save-btn"
            onClick={() =>
              upsertQuota.mutate({
                scopeType: "project",
                scopeId: projectId,
                rpmLimit: Number.parseInt(rpmLimit, 10) || 60
              })
            }
          >
            Save Project Quota
          </Button>
          {quotas.length > 0 && (
            <Badge variant="neutral">Active RPM: {quotas[0].rpmLimit ?? "unlimited"}</Badge>
          )}
        </div>

        <div className="flex flex-col gap-1.5 text-xs" data-testid="ce-av-logs-list">
          {logs.slice(0, 25).map((l) => (
            <div
              key={l.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded border border-border px-3 py-2 font-mono"
            >
              <div className="flex items-center gap-2">
                <Badge variant={l.decision === "blocked" || l.decision === "rate_limited" ? "danger" : "success"}>
                  {l.decision}
                </Badge>
                <Badge variant="neutral">{l.method}</Badge>
                <span className="truncate max-w-md">{l.targetUrl}</span>
                {l.hookNotes && <span className="text-muted">({l.hookNotes})</span>}
              </div>
              <span className="text-muted">
                HTTP {l.statusCode ?? "-"} ({l.latencyMs}ms)
              </span>
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
};

export const CeAvDelegationsSection = () => {
  const { t } = useTranslation();
  const { currentProject } = useProject();
  const projectId = currentProject?.id ?? "";
  const { data: delegations = [] } = useCeAvDelegations(projectId);
  const createDel = useCreateCeAvDelegation(projectId);
  const revokeDel = useRevokeCeAvDelegation(projectId);
  const [delegatee, setDelegatee] = useState("");
  const [maxCalls, setMaxCalls] = useState("10");

  return (
    <Card className="mt-6" data-testid="ce-av-delegations-section">
      <CardHeader>
        <CardTitle>
          {t("ce.agentVault.delegationsTitle", { defaultValue: "CE Agent Vault Delegations" })}
        </CardTitle>
        <CardDescription>
          {t("ce.agentVault.delegationsDesc", {
            defaultValue:
              "Delegate scoped, time- and call-limited access to AI agents and revoke anytime."
          })}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="flex gap-2">
          <Input
            placeholder="Delegatee agent name"
            value={delegatee}
            onChange={(e) => setDelegatee(e.target.value)}
            className="w-56"
            data-testid="ce-av-del-name"
          />
          <Input
            placeholder="Max calls"
            value={maxCalls}
            onChange={(e) => setMaxCalls(e.target.value)}
            className="w-28"
          />
          <Button
            type="button"
            size="sm"
            variant="project"
            isDisabled={!delegatee.trim()}
            data-testid="ce-av-del-create-btn"
            onClick={async () => {
              await createDel.mutateAsync({
                delegateeName: delegatee.trim(),
                maxCalls: Number.parseInt(maxCalls, 10) || 10,
                ttlMinutes: 60
              });
              setDelegatee("");
            }}
          >
            Delegate Access
          </Button>
        </div>
        <div className="flex flex-col gap-1.5" data-testid="ce-av-del-list">
          {delegations.map((d) => (
            <div
              key={d.id}
              className="flex items-center justify-between rounded border border-border px-3 py-2 text-xs"
            >
              <span>
                {d.delegateeName} — {d.usedCalls}/{d.maxCalls ?? "∞"} calls{" "}
                <Badge variant={d.revokedAt ? "danger" : "success"}>
                  {d.revokedAt ? "revoked" : "active"}
                </Badge>
              </span>
              {!d.revokedAt && (
                <Button
                  type="button"
                  size="xs"
                  variant="danger"
                  onClick={() => revokeDel.mutate(d.id)}
                >
                  Revoke
                </Button>
              )}
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
};

export const CeAvSettingsSection = () => {
  const { t } = useTranslation();
  const { currentProject } = useProject();
  const projectId = currentProject?.id ?? "";
  const { data: quotas = [] } = useCeAvQuotas(projectId);
  const upsertQuota = useUpsertCeAvQuota(projectId);
  const projectQuota = quotas.find((q) => q.scopeType === "project" && q.scopeId === projectId);

  const [rpmLimit, setRpmLimit] = useState(String(projectQuota?.rpmLimit ?? 120));
  const [dailyLimit, setDailyLimit] = useState(String(projectQuota?.dailyRequestLimit ?? 5000));
  const [monthlyTokens, setMonthlyTokens] = useState(
    String(projectQuota?.monthlyTokenLimit ?? 5000000)
  );

  return (
    <Card className="mt-6" data-testid="ce-av-settings-section">
      <CardHeader>
        <CardTitle>
          {t("ce.agentVault.settingsTitle", {
            defaultValue: "CE Agent Vault Project Quotas & SSRF Guardrails"
          })}
        </CardTitle>
        <CardDescription>
          {t("ce.agentVault.settingsDesc", {
            defaultValue:
              "Configure default RPM, daily request, and monthly LLM token limits. Private RFC1918 and cloud metadata IPs are blocked by default."
          })}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="grid grid-cols-1 gap-2 md:grid-cols-3">
          <Input
            placeholder="RPM Limit"
            value={rpmLimit}
            onChange={(e) => setRpmLimit(e.target.value)}
            data-testid="ce-av-settings-rpm"
          />
          <Input
            placeholder="Daily Request Limit"
            value={dailyLimit}
            onChange={(e) => setDailyLimit(e.target.value)}
            data-testid="ce-av-settings-daily"
          />
          <Input
            placeholder="Monthly Token Limit"
            value={monthlyTokens}
            onChange={(e) => setMonthlyTokens(e.target.value)}
            data-testid="ce-av-settings-tokens"
          />
        </div>
        <div className="flex items-center justify-between">
          <div className="text-xs text-muted">
            Current policy:{" "}
            <Badge variant="neutral">RPM {projectQuota?.rpmLimit ?? "unlimited"}</Badge>{" "}
            <Badge variant="neutral">Daily {projectQuota?.dailyRequestLimit ?? "unlimited"}</Badge>{" "}
            <Badge variant="neutral">Tokens {projectQuota?.monthlyTokenLimit ?? "unlimited"}</Badge>
          </div>
          <Button
            type="button"
            size="sm"
            variant="project"
            data-testid="ce-av-settings-save-btn"
            onClick={async () => {
              await upsertQuota.mutateAsync({
                scopeType: "project",
                scopeId: projectId,
                rpmLimit: Number.parseInt(rpmLimit, 10) || null,
                dailyRequestLimit: Number.parseInt(dailyLimit, 10) || null,
                monthlyTokenLimit: Number.parseInt(monthlyTokens, 10) || null
              });
              createNotification({ text: "Agent Vault project settings saved.", type: "success" });
            }}
          >
            Save Project Policy
          </Button>
        </div>
        <CeAvS3SessionLogStoragePanel projectId={projectId} />
      </CardContent>
    </Card>
  );
};

const CeAvS3SessionLogStoragePanel = ({ projectId }: { projectId: string }) => {
  const { data: storage } = useCeAvSessionLogStorage(projectId);
  const upsertStorage = useUpsertCeAvSessionLogStorage(projectId);
  const testStorage = useTestCeAvSessionLogStorage(projectId);

  const [storageBackend, setStorageBackend] = useState<"db" | "s3">(
    storage?.storageBackend ?? "db"
  );
  const [s3Bucket, setS3Bucket] = useState(storage?.s3Bucket ?? "");
  const [s3Endpoint, setS3Endpoint] = useState(storage?.s3Endpoint ?? "");
  const [s3Region, setS3Region] = useState(storage?.s3Region ?? "us-east-1");
  const [alertWebhookUrl, setAlertWebhookUrl] = useState(storage?.alertWebhookUrl ?? "");

  return (
    <div
      className="mt-4 flex flex-col gap-2 border-t border-border pt-4"
      data-testid="ce-av-s3-session-log-storage"
    >
      <span className="text-sm font-medium">
        External S3 / RustFS Session Log Storage & Alert Webhook
      </span>
      <div className="flex flex-wrap gap-2">
        <select
          className="h-9 rounded-md border border-border bg-mineshaft-800 px-2 text-xs text-foreground"
          value={storageBackend}
          onChange={(e) => setStorageBackend(e.target.value as "db" | "s3")}
        >
          <option value="db">Database (Default)</option>
          <option value="s3">External S3 / RustFS</option>
        </select>
        <Input
          placeholder="S3 Bucket (e.g. av-session-logs)"
          value={s3Bucket}
          onChange={(e) => setS3Bucket(e.target.value)}
          className="w-48"
        />
        <Input
          placeholder="Endpoint (e.g. http://rustfs:9000)"
          value={s3Endpoint}
          onChange={(e) => setS3Endpoint(e.target.value)}
          className="w-52"
        />
        <Input
          placeholder="Region"
          value={s3Region}
          onChange={(e) => setS3Region(e.target.value)}
          className="w-28"
        />
        <Input
          placeholder="Alert Webhook URL (optional)"
          value={alertWebhookUrl}
          onChange={(e) => setAlertWebhookUrl(e.target.value)}
          className="w-56"
        />
      </div>
      <div className="flex gap-2">
        <Button
          type="button"
          size="xs"
          variant="project"
          onClick={async () => {
            await upsertStorage.mutateAsync({
              storageBackend,
              s3Bucket: s3Bucket || null,
              s3Endpoint: s3Endpoint || null,
              s3Region: s3Region || null,
              s3ForcePathStyle: Boolean(s3Endpoint),
              alertWebhookUrl: alertWebhookUrl || null
            });
            createNotification({
              text: "Agent Vault session log storage settings saved.",
              type: "success"
            });
          }}
        >
          Save Log Storage
        </Button>
        <Button
          type="button"
          size="xs"
          variant="outline"
          onClick={async () => {
            const res = await testStorage.mutateAsync({
              s3Bucket,
              s3Endpoint,
              s3Region
            });
            createNotification({
              text: res.message,
              type: res.ok ? "success" : "error"
            });
          }}
        >
          Test S3 Connection
        </Button>
      </div>
    </div>
  );
};
