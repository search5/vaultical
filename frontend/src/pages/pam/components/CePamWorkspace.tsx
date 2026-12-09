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
import {
  fetchCePamRecording,
  TCePamResourceType,
  useCePamAccessRequests,
  useCePamAccounts,
  useCePamApprovalPolicies,
  useCePamDiscovery,
  useCePamFolders,
  useCePamPosturePolicies,
  useCePamRecordingStorageSettings,
  useCePamResources,
  useCePamSessionActivities,
  useCePamSessions,
  useCreateCePamAccessRequest,
  useCreateCePamAccount,
  useCreateCePamApprovalPolicy,
  useCreateCePamDiscoverySource,
  useCreateCePamFolder,
  useCreateCePamPosturePolicy,
  useCreateCePamResource,
  useDeleteCePamApprovalPolicy,
  useDeleteCePamPosturePolicy,
  useDeleteCePamResource,
  useExecuteCePamSql,
  useHeartbeatCePamResource,
  useImportCePamDiscoveredAsset,
  useIssueCePamSessionTicket,
  useReviewCePamAccessRequest,
  useRotateCePamAccount,
  useSaveCePamRecording,
  useScanCePamDiscoverySource,
  useTerminateCePamSession,
  useTestCePamRecordingStorageSettings,
  useUpsertCePamRecordingStorageSettings
} from "@app/hooks/api/pamCe";

import { CePamAsciicastPlayer } from "./CePamAsciicastPlayer";
import { CePamDataExplorer } from "./CePamDataExplorer";
import { CePamRdpViewer } from "./CePamRdpViewer";
import { CePamWebTerminal } from "./CePamWebTerminal";

const extractError = (err: unknown, fallback: string) => {
  const msg = (err as { response?: { data?: { message?: string } } })?.response?.data?.message;
  if (typeof msg === "string" && msg.trim()) return msg;
  if (err instanceof Error && err.message) return err.message;
  return fallback;
};

type TabKey = "vault" | "requests" | "sessions" | "governance";

export const CePamWorkspace = () => {
  const { t } = useTranslation();
  const [activeTab, setActiveTab] = useState<TabKey>("vault");

  const { data: resourcesData } = useCePamResources();
  const resources = resourcesData?.resources ?? [];
  const activeRecordingBackend = resourcesData?.activeRecordingBackend ?? "db";
  const { data: folders = [] } = useCePamFolders();
  const createFolder = useCreateCePamFolder();
  const [folderName, setFolderName] = useState("");
  const [selectedFolderId, setSelectedFolderId] = useState<string>("");
  const { data: accounts = [] } = useCePamAccounts();
  const { data: accessRequests = [] } = useCePamAccessRequests();
  const { data: sessions = [] } = useCePamSessions();
  const { data: discovery } = useCePamDiscovery();
  const { data: posturePolicies = [] } = useCePamPosturePolicies();

  const createResource = useCreateCePamResource();
  const deleteResource = useDeleteCePamResource();
  const heartbeatResource = useHeartbeatCePamResource();
  const createAccount = useCreateCePamAccount();
  const rotateAccount = useRotateCePamAccount();
  const createRequest = useCreateCePamAccessRequest();
  const reviewRequest = useReviewCePamAccessRequest();
  const issueTicket = useIssueCePamSessionTicket();
  const terminateSession = useTerminateCePamSession();
  const executeSql = useExecuteCePamSql();
  const saveRecording = useSaveCePamRecording();
  const createDiscovery = useCreateCePamDiscoverySource();
  const scanDiscovery = useScanCePamDiscoverySource();
  const importAsset = useImportCePamDiscoveredAsset();
  const createPosture = useCreateCePamPosturePolicy();
  const deletePosture = useDeleteCePamPosturePolicy();

  // Phase 1 Resource & Account form state
  const [resName, setResName] = useState("");
  const [resType, setResType] = useState<TCePamResourceType>("postgres");
  const [resHost, setResHost] = useState("");
  const [resPort, setResPort] = useState("5432");
  const [resDb, setResDb] = useState("infisical");

  const [accResourceId, setAccResourceId] = useState("");
  const [accName, setAccName] = useState("");
  const [accUsername, setAccUsername] = useState("");
  const [accPassword, setAccPassword] = useState("");
  const [accRequireApproval, setAccRequireApproval] = useState(true);

  // Phase 2 JIT Request form state
  const [reqAccountId, setReqAccountId] = useState("");
  const [reqJustification, setReqJustification] = useState("");
  const [reqTtl, setReqTtl] = useState("30");
  const [reqBreakGlass, setReqBreakGlass] = useState(false);

  // Phase 2-3 Active Session / SQL Console / Recording state
  const [selectedSessionId, setSelectedSessionId] = useState("");
  const [sqlText, setSqlText] = useState("SELECT current_user, current_database();");
  const [sqlResult, setSqlResult] = useState<{
    columns: string[];
    rows: Record<string, unknown>[];
    rowCount: number;
    durationMs: number;
  } | null>(null);
  const [sqlError, setSqlError] = useState<string | null>(null);
  const [nativeTcpInfo, setNativeTcpInfo] = useState<{
    sessionId: string;
    host: string;
    port: number;
    ticket: string;
  } | null>(null);
  const [activeTerminal, setActiveTerminal] = useState<{
    sessionId: string;
    ticket: string;
    protocol: "ssh" | "rdp";
  } | null>(null);
  const [activeWebProxyUrl, setActiveWebProxyUrl] = useState<string | null>(null);
  const [recordingContent, setRecordingContent] = useState<string | null>(null);
  const { data: activities = [] } = useCePamSessionActivities(selectedSessionId);

  // Phase 4 Discovery & Posture state
  const [discName, setDiscName] = useState("");
  const [discTargetHost, setDiscTargetHost] = useState("ce-db");
  const [discTargetPort, setDiscTargetPort] = useState("5432");
  const [postureName, setPostureName] = useState("");
  const [requireDiskEnc, setRequireDiskEnc] = useState(true);

  const handleCreateResource = async () => {
    try {
      const created = await createResource.mutateAsync({
        name: resName.trim(),
        resourceType: resType,
        host: resHost.trim(),
        port: Number.parseInt(resPort, 10) || 5432,
        connectionConfig: [
          "postgres",
          "mysql",
          "mongodb",
          "mssql",
          "clickhouse",
          "cubrid"
        ].includes(resType)
          ? { database: resDb.trim() }
          : {}
      });
      setResName("");
      setResHost("");
      if (!accResourceId) setAccResourceId(created.id);
      createNotification({
        text: t("ce.pam.resourceCreated", { defaultValue: "PAM resource created." }),
        type: "success"
      });
    } catch (err) {
      createNotification({
        text: extractError(err, "Failed to create PAM resource."),
        type: "error"
      });
    }
  };

  const handleHeartbeat = async (id: string) => {
    try {
      const res = await heartbeatResource.mutateAsync(id);
      createNotification({
        text: `${res.healthy ? "Healthy" : "Unhealthy"} (${res.latencyMs}ms): ${res.message}`,
        type: res.healthy ? "success" : "error"
      });
    } catch (err) {
      createNotification({ text: extractError(err, "Heartbeat failed."), type: "error" });
    }
  };

  const handleCreateAccount = async () => {
    try {
      const targetResId = accResourceId || resources[0]?.id;
      if (!targetResId) return;
      const created = await createAccount.mutateAsync({
        resourceId: targetResId,
        name: accName.trim(),
        username: accUsername.trim(),
        authType: "password",
        credentials: { password: accPassword },
        requireApproval: accRequireApproval
      });
      setAccName("");
      setAccUsername("");
      setAccPassword("");
      if (!reqAccountId) setReqAccountId(created.id);
      createNotification({
        text: t("ce.pam.accountCreated", { defaultValue: "PAM account vaulted with KMS." }),
        type: "success"
      });
    } catch (err) {
      createNotification({
        text: extractError(err, "Failed to create PAM account."),
        type: "error"
      });
    }
  };

  const handleRotate = async (accountId: string) => {
    try {
      await rotateAccount.mutateAsync({ id: accountId, skipRemoteUpdate: true });
      createNotification({
        text: t("ce.pam.accountRotated", { defaultValue: "PAM account credentials rotated." }),
        type: "success"
      });
    } catch (err) {
      createNotification({ text: extractError(err, "Rotation failed."), type: "error" });
    }
  };

  const handleCreateRequest = async () => {
    try {
      const targetAccId = reqAccountId || accounts[0]?.id;
      if (!targetAccId) return;
      await createRequest.mutateAsync({
        accountId: targetAccId,
        justification: reqJustification.trim(),
        ttlMinutes: Number.parseInt(reqTtl, 10) || 30,
        isBreakGlass: reqBreakGlass
      });
      setReqJustification("");
      createNotification({
        text: reqBreakGlass
          ? t("ce.pam.breakGlassGranted", { defaultValue: "Break-glass access granted." })
          : t("ce.pam.requestSubmitted", { defaultValue: "JIT access request submitted." }),
        type: "success"
      });
    } catch (err) {
      createNotification({
        text: extractError(err, "Failed to create access request."),
        type: "error"
      });
    }
  };

  const handleStartSession = async (accountId: string, enableNativeTcp: boolean) => {
    try {
      const res = await issueTicket.mutateAsync({
        accountId,
        enableNativeTcp,
        devicePosture: {
          os: "macOS",
          osVersion: "15.0.0",
          diskEncrypted: true,
          firewallEnabled: true,
          mtlsCertValid: true
        }
      });
      setSelectedSessionId(res.session.id);
      setActiveTab("sessions");
      if (res.session.protocol === "ssh" || res.session.protocol === "rdp") {
        setActiveTerminal({
          sessionId: res.session.id,
          ticket: res.ticket,
          protocol: res.session.protocol
        });
      } else {
        setActiveTerminal(null);
      }
      if (res.session.protocol === "web") {
        setActiveWebProxyUrl(`/api/v1/ce/pam/web-proxy/${res.session.id}/`);
      } else {
        setActiveWebProxyUrl(null);
      }
      if (res.nativeTcp) {
        setNativeTcpInfo({
          sessionId: res.session.id,
          host: res.nativeTcp.listenHost,
          port: res.nativeTcp.listenPort,
          ticket: res.ticket
        });
      }
      createNotification({
        text: t("ce.pam.sessionStarted", { defaultValue: "PAM brokered session started." }),
        type: "success"
      });
    } catch (err) {
      createNotification({
        text: extractError(err, "Failed to start PAM session."),
        type: "error"
      });
    }
  };

  const handleRunSql = async () => {
    if (!selectedSessionId) return;
    setSqlError(null);
    setSqlResult(null);
    try {
      const res = await executeSql.mutateAsync({ sessionId: selectedSessionId, sql: sqlText });
      setSqlResult(res);
    } catch (err) {
      setSqlError(extractError(err, "SQL execution failed."));
    }
  };

  const handleSaveDemoRecording = async () => {
    if (!selectedSessionId) return;
    try {
      const cast = [
        JSON.stringify({ version: 2, width: 120, height: 36, timestamp: Math.floor(Date.now() / 1000) }),
        JSON.stringify([0.1, "o", "$ psql --brokered\r\n"]),
        JSON.stringify([0.4, "o", "SELECT current_user; -> infisical\r\n"])
      ].join("\n");
      await saveRecording.mutateAsync({
        sessionId: selectedSessionId,
        format: "asciicast-v2",
        content: cast,
        durationMs: 400
      });
      const loaded = await fetchCePamRecording(selectedSessionId);
      setRecordingContent(loaded.content ?? "");
      createNotification({
        text: t("ce.pam.recordingSaved", { defaultValue: "Encrypted session recording saved." }),
        type: "success"
      });
    } catch (err) {
      createNotification({
        text: extractError(err, "Failed to save recording."),
        type: "error"
      });
    }
  };

  const handleLoadRecording = async (sessionId: string) => {
    try {
      const loaded = await fetchCePamRecording(sessionId);
      setRecordingContent(loaded.content ?? "");
    } catch (err) {
      createNotification({
        text: extractError(err, "No recording found for this session."),
        type: "error"
      });
    }
  };

  return (
    <Card className="mt-6" data-testid="ce-pam-workspace">
      <CardHeader className="border-b">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <CardTitle>
              {t("ce.pam.title", { defaultValue: "CE Privileged Access Manager (PAM)" })}
            </CardTitle>
            <CardDescription>
              {t("ce.pam.description", {
                defaultValue:
                  "Zero-standing-privilege vaulting, JIT approvals, web & native session brokering, encrypted recordings, discovery, and device posture."
              })}
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            <Badge variant="neutral" data-testid="ce-pam-storage-badge">
              {t("ce.pam.recordingBackend", {
                backend: activeRecordingBackend.toUpperCase(),
                defaultValue: "Recording: {{backend}}"
              })}
            </Badge>
            <Badge variant="success">
              {resources.length} {t("ce.pam.resourcesCount", { defaultValue: "Resources" })}
            </Badge>
          </div>
        </div>
        <div className="mt-3 flex flex-wrap gap-2">
          {(
            [
              ["vault", t("ce.pam.tabVault", { defaultValue: "Resources & Accounts" })],
              ["requests", t("ce.pam.tabRequests", { defaultValue: "JIT Access Requests" })],
              ["sessions", t("ce.pam.tabSessions", { defaultValue: "Sessions & SQL Console" })],
              ["governance", t("ce.pam.tabGovernance", { defaultValue: "Discovery & Posture" })]
            ] as [TabKey, string][]
          ).map(([key, label]) => (
            <Button
              key={key}
              type="button"
              size="xs"
              variant={activeTab === key ? "project" : "outline"}
              data-testid={`ce-pam-tab-${key}`}
              onClick={() => setActiveTab(key)}
            >
              {label}
            </Button>
          ))}
        </div>
      </CardHeader>

      <CardContent className="flex flex-col gap-6 pt-4">
        {activeTab === "vault" && (
          <>
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <div className="flex flex-col gap-2 rounded-md border border-border p-3">
                <span className="text-sm font-medium">
                  {t("ce.pam.addResourceTitle", { defaultValue: "Add Privileged Resource" })}
                </span>
                <Input
                  data-testid="ce-pam-res-name"
                  placeholder="Prod Postgres"
                  value={resName}
                  onChange={(e) => setResName(e.target.value)}
                />
                <div className="grid grid-cols-3 gap-2">
                  <select
                    aria-label="Resource Type"
                    data-testid="ce-pam-res-type"
                    className="rounded-md border border-border bg-transparent px-2 py-1 text-sm"
                    value={resType}
                    onChange={(e) => setResType(e.target.value as TCePamResourceType)}
                  >
                    <option value="postgres">PostgreSQL</option>
                    <option value="mysql">MySQL / MariaDB</option>
                    <option value="redis">Redis</option>
                    <option value="mongodb">MongoDB</option>
                    <option value="mssql">MSSQL (SQL Server)</option>
                    <option value="clickhouse">ClickHouse</option>
                    <option value="cubrid">CUBRID</option>
                    <option value="kubernetes">Kubernetes API</option>
                    <option value="ssh">SSH</option>
                    <option value="web">Web Console</option>
                    <option value="rdp">RDP</option>
                    <option value="active_directory">Active Directory (Windows AD)</option>
                  </select>
                  <Input
                    data-testid="ce-pam-res-host"
                    placeholder="ce-db"
                    value={resHost}
                    onChange={(e) => setResHost(e.target.value)}
                  />
                  <Input
                    data-testid="ce-pam-res-port"
                    placeholder="5432"
                    value={resPort}
                    onChange={(e) => setResPort(e.target.value)}
                  />
                </div>
                {(resType === "postgres" || resType === "mysql") && (
                  <Input
                    data-testid="ce-pam-res-db"
                    placeholder="Database name"
                    value={resDb}
                    onChange={(e) => setResDb(e.target.value)}
                  />
                )}
                <Button
                  type="button"
                  variant="project"
                  size="sm"
                  data-testid="ce-pam-create-res-btn"
                  isDisabled={!resName.trim() || !resHost.trim()}
                  isPending={createResource.isPending}
                  onClick={handleCreateResource}
                >
                  {t("ce.pam.createResourceBtn", { defaultValue: "Create Resource" })}
                </Button>
              </div>

              <div className="flex flex-col gap-2 rounded-md border border-border p-3">
                <span className="text-sm font-medium">
                  {t("ce.pam.addAccountTitle", { defaultValue: "Vault Privileged Account" })}
                </span>
                <select
                  aria-label="Target Resource"
                  data-testid="ce-pam-acc-resource"
                  className="rounded-md border border-border bg-transparent px-2 py-1.5 text-sm"
                  value={accResourceId || resources[0]?.id || ""}
                  onChange={(e) => setAccResourceId(e.target.value)}
                >
                  <option value="">Select Resource</option>
                  {resources.map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.name} ({r.resourceType})
                    </option>
                  ))}
                </select>
                <div className="grid grid-cols-2 gap-2">
                  <Input
                    data-testid="ce-pam-acc-name"
                    placeholder="DBA Admin"
                    value={accName}
                    onChange={(e) => setAccName(e.target.value)}
                  />
                  <Input
                    data-testid="ce-pam-acc-username"
                    placeholder="infisical"
                    value={accUsername}
                    onChange={(e) => setAccUsername(e.target.value)}
                  />
                </div>
                <Input
                  data-testid="ce-pam-acc-password"
                  type="password"
                  placeholder="Account password (encrypted via KMS)"
                  value={accPassword}
                  onChange={(e) => setAccPassword(e.target.value)}
                />
                <label htmlFor="ce-pam-require-approval" className="flex items-center gap-2 text-xs">
                  <input
                    id="ce-pam-require-approval"
                    type="checkbox"
                    checked={accRequireApproval}
                    onChange={(e) => setAccRequireApproval(e.target.checked)}
                  />
                  {t("ce.pam.requireApproval", {
                    defaultValue: "Require JIT Approval before session launch"
                  })}
                </label>
                <Button
                  type="button"
                  variant="project"
                  size="sm"
                  data-testid="ce-pam-create-acc-btn"
                  isDisabled={!(accResourceId || resources[0]?.id) || !accName.trim() || !accUsername.trim()}
                  isPending={createAccount.isPending}
                  onClick={handleCreateAccount}
                >
                  {t("ce.pam.vaultAccountBtn", { defaultValue: "Vault Account" })}
                </Button>
              </div>
            </div>

            <div className="flex flex-col gap-2" data-testid="ce-pam-resources-list">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-medium text-muted">
                  {t("ce.pam.resourcesHeading", { defaultValue: "Privileged Resources" })} (
                  {folders.length} Folders)
                </span>
                <div className="flex items-center gap-1.5">
                  <Input
                    placeholder="New folder..."
                    value={folderName}
                    onChange={(e) => setFolderName(e.target.value)}
                    className="w-36"
                    data-testid="ce-pam-folder-input"
                  />
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    isDisabled={!folderName.trim() || createFolder.isPending}
                    data-testid="ce-pam-create-folder-btn"
                    onClick={async () => {
                      await createFolder.mutateAsync({ name: folderName.trim() });
                      setFolderName("");
                    }}
                  >
                    Add Folder
                  </Button>
                  {folders.length > 0 && (
                    <select
                      aria-label="Filter by Folder"
                      className="rounded border border-border bg-mineshaft-800 px-2 py-1 text-xs"
                      value={selectedFolderId}
                      onChange={(e) => setSelectedFolderId(e.target.value)}
                      data-testid="ce-pam-folder-filter"
                    >
                      <option value="">All Folders</option>
                      {folders.map((f) => (
                        <option key={f.id} value={f.id}>
                          {f.name}
                        </option>
                      ))}
                    </select>
                  )}
                </div>
              </div>
              {resources.length === 0 ? (
                <div className="rounded border border-border p-3 text-xs text-muted">
                  No PAM resources configured yet.
                </div>
              ) : (
                resources
                  .filter((r) => !selectedFolderId || r.folderId === selectedFolderId)
                  .map((r) => (
                  <div
                    key={r.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded border border-border p-2.5 text-xs"
                  >
                    <div className="flex items-center gap-2">
                      <span className="font-medium">{r.name}</span>
                      <Badge variant="neutral">{r.resourceType}</Badge>
                      <span className="font-mono text-muted">
                        {r.host}:{r.port}
                      </span>
                      <Badge
                        variant={r.healthStatus === "healthy" ? "success" : "neutral"}
                        data-testid={`ce-pam-health-${r.id}`}
                      >
                        {r.healthStatus}
                      </Badge>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <Button
                        type="button"
                        size="xs"
                        variant="outline"
                        data-testid={`ce-pam-heartbeat-${r.id}`}
                        onClick={() => handleHeartbeat(r.id)}
                      >
                        Heartbeat
                      </Button>
                      <Button
                        type="button"
                        size="xs"
                        variant="danger"
                        onClick={() => deleteResource.mutate(r.id)}
                      >
                        Delete
                      </Button>
                    </div>
                  </div>
                ))
              )}
            </div>

            <div className="flex flex-col gap-2" data-testid="ce-pam-accounts-list">
              <span className="text-xs font-medium text-muted">
                {t("ce.pam.accountsHeading", { defaultValue: "Vaulted Accounts" })}
              </span>
              {accounts.map((acc) => (
                <div
                  key={acc.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded border border-border p-2.5 text-xs"
                >
                  <div className="flex items-center gap-2">
                    <span className="font-medium">{acc.name}</span>
                    <span className="font-mono text-muted">({acc.username})</span>
                    {acc.requireApproval && <Badge variant="neutral">JIT Required</Badge>}
                    {acc.lastRotatedAt && <Badge variant="success">Rotated</Badge>}
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Button
                      type="button"
                      size="xs"
                      variant="outline"
                      data-testid={`ce-pam-rotate-${acc.id}`}
                      onClick={() => handleRotate(acc.id)}
                    >
                      Rotate
                    </Button>
                    <Button
                      type="button"
                      size="xs"
                      variant="project"
                      data-testid={`ce-pam-connect-web-${acc.id}`}
                      onClick={() => handleStartSession(acc.id, false)}
                    >
                      Web Connect
                    </Button>
                    <Button
                      type="button"
                      size="xs"
                      variant="outline"
                      data-testid={`ce-pam-connect-tcp-${acc.id}`}
                      onClick={() => handleStartSession(acc.id, true)}
                    >
                      Native TCP
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          </>
        )}

        {activeTab === "requests" && (
          <div className="flex flex-col gap-4" data-testid="ce-pam-requests-tab">
            <div className="flex flex-col gap-2 rounded-md border border-border p-3">
              <span className="text-sm font-medium">
                {t("ce.pam.requestAccessTitle", { defaultValue: "Request Temporary JIT Access" })}
              </span>
              <div className="grid grid-cols-1 gap-2 md:grid-cols-3">
                <select
                  aria-label="Account"
                  data-testid="ce-pam-req-account"
                  className="rounded-md border border-border bg-transparent px-2 py-1.5 text-sm"
                  value={reqAccountId || accounts[0]?.id || ""}
                  onChange={(e) => setReqAccountId(e.target.value)}
                >
                  <option value="">Select Account</option>
                  {accounts.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name} ({a.username})
                    </option>
                  ))}
                </select>
                <Input
                  data-testid="ce-pam-req-justification"
                  placeholder="Incident #1234 diagnostics"
                  value={reqJustification}
                  onChange={(e) => setReqJustification(e.target.value)}
                />
                <Input
                  data-testid="ce-pam-req-ttl"
                  type="number"
                  placeholder="TTL minutes"
                  value={reqTtl}
                  onChange={(e) => setReqTtl(e.target.value)}
                />
              </div>
              <div className="flex items-center justify-between gap-2">
                <label htmlFor="ce-pam-break-glass" className="flex items-center gap-2 text-xs">
                  <input
                    id="ce-pam-break-glass"
                    type="checkbox"
                    checked={reqBreakGlass}
                    onChange={(e) => setReqBreakGlass(e.target.checked)}
                  />
                  Break-Glass Emergency Access (immediate approval + high-risk audit)
                </label>
                <Button
                  type="button"
                  size="sm"
                  variant="project"
                  data-testid="ce-pam-submit-req-btn"
                  isDisabled={!(reqAccountId || accounts[0]?.id) || !reqJustification.trim()}
                  onClick={handleCreateRequest}
                >
                  Submit Request
                </Button>
              </div>
            </div>

            <div className="flex flex-col gap-2" data-testid="ce-pam-requests-list">
              {accessRequests.map((req) => (
                <div
                  key={req.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded border border-border p-2.5 text-xs"
                >
                  <div className="flex items-center gap-2">
                    <Badge variant={req.status === "approved" ? "success" : "neutral"}>
                      {req.status}
                    </Badge>
                    {req.isBreakGlass && <Badge variant="danger">Break-Glass</Badge>}
                    <span>{req.justification}</span>
                    <span className="text-muted">({req.ttlMinutes}m)</span>
                  </div>
                  {req.status === "pending" && (
                    <div className="flex items-center gap-1.5">
                      <Button
                        type="button"
                        size="xs"
                        variant="project"
                        data-testid={`ce-pam-approve-${req.id}`}
                        onClick={() =>
                          reviewRequest.mutate({ id: req.id, decision: "approve" })
                        }
                      >
                        Approve
                      </Button>
                      <Button
                        type="button"
                        size="xs"
                        variant="danger"
                        onClick={() =>
                          reviewRequest.mutate({ id: req.id, decision: "reject" })
                        }
                      >
                        Reject
                      </Button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {activeTab === "sessions" && (
          <div className="flex flex-col gap-4" data-testid="ce-pam-sessions-tab">
            {nativeTcpInfo && (
              <Alert variant="info" data-testid="ce-pam-native-tcp-banner">
                <AlertTitle>Native TCP Broker Ready</AlertTitle>
                <AlertDescription className="font-mono text-xs">
                  Endpoint: {nativeTcpInfo.host}:{nativeTcpInfo.port} | Ticket: {nativeTcpInfo.ticket}
                </AlertDescription>
              </Alert>
            )}

            <div className="flex flex-col gap-2" data-testid="ce-pam-sessions-list">
              {sessions.map((s) => (
                <div
                  key={s.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded border border-border p-2.5 text-xs"
                >
                  <div className="flex items-center gap-2">
                    <Badge variant={s.status === "active" ? "success" : "neutral"}>{s.status}</Badge>
                    <Badge variant="neutral">{s.protocol}</Badge>
                    <span className="font-mono">{s.id.slice(0, 8)}</span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Button
                      type="button"
                      size="xs"
                      variant="outline"
                      data-testid={`ce-pam-select-session-${s.id}`}
                      onClick={() => setSelectedSessionId(s.id)}
                    >
                      Open Console
                    </Button>
                    <Button
                      type="button"
                      size="xs"
                      variant="outline"
                      onClick={() => handleLoadRecording(s.id)}
                    >
                      Playback
                    </Button>
                    {s.status === "active" && (
                      <Button
                        type="button"
                        size="xs"
                        variant="danger"
                        data-testid={`ce-pam-terminate-${s.id}`}
                        onClick={() => terminateSession.mutate(s.id)}
                      >
                        Terminate
                      </Button>
                    )}
                  </div>
                </div>
              ))}
            </div>

            {activeTerminal && activeTerminal.protocol === "ssh" && (
              <CePamWebTerminal
                key={activeTerminal.sessionId}
                sessionId={activeTerminal.sessionId}
                ticket={activeTerminal.ticket}
                protocol="ssh"
                onDisconnect={() => setActiveTerminal(null)}
              />
            )}

            {activeTerminal && activeTerminal.protocol === "rdp" && (
              <CePamRdpViewer
                key={activeTerminal.sessionId}
                sessionId={activeTerminal.sessionId}
                ticket={activeTerminal.ticket}
                onDisconnect={() => setActiveTerminal(null)}
              />
            )}

            {activeWebProxyUrl && (
              <Alert variant="info" data-testid="ce-pam-web-proxy-banner">
                <AlertTitle>Web Reverse Proxy Session Ready</AlertTitle>
                <AlertDescription>
                  <a
                    href={activeWebProxyUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="underline"
                  >
                    Open Brokered Web Console ({activeWebProxyUrl})
                  </a>
                </AlertDescription>
              </Alert>
            )}

            {selectedSessionId && (
              <div
                className="flex flex-col gap-3 rounded-md border border-border p-3"
                data-testid="ce-pam-sql-console"
              >
                <div className="flex items-center justify-between">
                  <span className="text-sm font-medium">
                    Brokered SQL Console & Recording ({selectedSessionId.slice(0, 8)})
                  </span>
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    data-testid="ce-pam-save-recording-btn"
                    onClick={handleSaveDemoRecording}
                  >
                    Save Asciicast Recording
                  </Button>
                </div>
                <textarea
                  aria-label="SQL Query"
                  data-testid="ce-pam-sql-input"
                  rows={2}
                  className="w-full rounded-md border border-border bg-transparent p-2 font-mono text-xs"
                  value={sqlText}
                  onChange={(e) => setSqlText(e.target.value)}
                />
                <div className="flex gap-2">
                  <Button
                    type="button"
                    size="sm"
                    variant="project"
                    data-testid="ce-pam-run-sql-btn"
                    isPending={executeSql.isPending}
                    onClick={handleRunSql}
                  >
                    Execute SQL
                  </Button>
                </div>
                {sqlError && (
                  <Alert variant="danger" data-testid="ce-pam-sql-error">
                    <AlertTitle>Query Blocked / Failed</AlertTitle>
                    <AlertDescription>{sqlError}</AlertDescription>
                  </Alert>
                )}
                {sqlResult && (
                  <div
                    className="overflow-x-auto rounded border border-border p-2 font-mono text-xs"
                    data-testid="ce-pam-sql-result"
                  >
                    <div className="mb-1 text-muted">
                      Rows: {sqlResult.rowCount} ({sqlResult.durationMs}ms)
                    </div>
                    <pre>{JSON.stringify(sqlResult.rows, null, 2)}</pre>
                  </div>
                )}
                {recordingContent && <CePamAsciicastPlayer content={recordingContent} />}
                <CePamDataExplorer sessionId={selectedSessionId} />
                {activities.length > 0 && (
                  <div className="flex flex-col gap-1 text-xs" data-testid="ce-pam-activities-list">
                    <span className="font-medium text-muted">Session Activity Audit</span>
                    {activities.map((act) => (
                      <div key={act.id} className="flex items-center gap-2 font-mono">
                        <Badge variant={act.blocked ? "danger" : "neutral"}>{act.eventType}</Badge>
                        <span>{act.payload}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {activeTab === "governance" && (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2" data-testid="ce-pam-governance-tab">
            <div className="flex flex-col gap-2 rounded-md border border-border p-3">
              <span className="text-sm font-medium">Resource Discovery</span>
              <Input
                data-testid="ce-pam-disc-name"
                placeholder="Internal DB Subnet"
                value={discName}
                onChange={(e) => setDiscName(e.target.value)}
              />
              <div className="grid grid-cols-2 gap-2">
                <Input
                  data-testid="ce-pam-disc-host"
                  placeholder="ce-db"
                  value={discTargetHost}
                  onChange={(e) => setDiscTargetHost(e.target.value)}
                />
                <Input
                  data-testid="ce-pam-disc-port"
                  placeholder="5432"
                  value={discTargetPort}
                  onChange={(e) => setDiscTargetPort(e.target.value)}
                />
              </div>
              <Button
                type="button"
                size="sm"
                variant="project"
                data-testid="ce-pam-create-disc-btn"
                isDisabled={!discName.trim()}
                onClick={async () => {
                  const src = await createDiscovery.mutateAsync({
                    name: discName.trim(),
                    provider: "network",
                    config: {
                      targets: [
                        {
                          name: `Discovered PG ${discTargetHost}`,
                          host: discTargetHost.trim(),
                          port: Number.parseInt(discTargetPort, 10) || 5432,
                          resourceType: "postgres"
                        }
                      ]
                    }
                  });
                  setDiscName("");
                  await scanDiscovery.mutateAsync(src.id);
                  createNotification({ text: "Discovery scan completed.", type: "success" });
                }}
              >
                Create & Scan Now
              </Button>
              <div className="flex flex-col gap-1.5 pt-2" data-testid="ce-pam-discovered-assets">
                {(discovery?.assets ?? []).map((asset) => (
                  <div
                    key={asset.id}
                    className="flex items-center justify-between rounded border border-border p-2 text-xs"
                  >
                    <span>
                      {asset.name} ({asset.host}:{asset.port}) — {asset.status}
                    </span>
                    {asset.status === "discovered" && (
                      <Button
                        type="button"
                        size="xs"
                        variant="outline"
                        data-testid={`ce-pam-import-${asset.id}`}
                        onClick={() => importAsset.mutate(asset.id)}
                      >
                        Import
                      </Button>
                    )}
                  </div>
                ))}
              </div>
            </div>

            <div className="flex flex-col gap-2 rounded-md border border-border p-3">
              <span className="text-sm font-medium">Device Posture Policies</span>
              <Input
                data-testid="ce-pam-posture-name"
                placeholder="Require Disk Encryption"
                value={postureName}
                onChange={(e) => setPostureName(e.target.value)}
              />
              <label htmlFor="ce-pam-posture-disk" className="flex items-center gap-2 text-xs">
                <input
                  id="ce-pam-posture-disk"
                  type="checkbox"
                  checked={requireDiskEnc}
                  onChange={(e) => setRequireDiskEnc(e.target.checked)}
                />
                Require Disk Encryption & Firewall
              </label>
              <Button
                type="button"
                size="sm"
                variant="project"
                data-testid="ce-pam-create-posture-btn"
                isDisabled={!postureName.trim()}
                onClick={async () => {
                  await createPosture.mutateAsync({
                    name: postureName.trim(),
                    isActive: true,
                    rules: {
                      requireDiskEncryption: requireDiskEnc,
                      requireFirewall: requireDiskEnc
                    }
                  });
                  setPostureName("");
                  createNotification({ text: "Device posture policy created.", type: "success" });
                }}
              >
                Add Posture Policy
              </Button>
              <div className="flex flex-col gap-1.5 pt-2" data-testid="ce-pam-posture-list">
                {posturePolicies.map((pol) => (
                  <div
                    key={pol.id}
                    className="flex items-center justify-between rounded border border-border p-2 text-xs"
                  >
                    <span>{pol.name}</span>
                    <Button
                      type="button"
                      size="xs"
                      variant="danger"
                      onClick={() => deletePosture.mutate(pol.id)}
                    >
                      Delete
                    </Button>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
        <CePamSettingsAndPoliciesPanel />
      </CardContent>
    </Card>
  );
};

const CePamSettingsAndPoliciesPanel = () => {
  const { data: storage } = useCePamRecordingStorageSettings();
  const upsertStorage = useUpsertCePamRecordingStorageSettings();
  const testStorage = useTestCePamRecordingStorageSettings();
  const { data: approvalPolicies = [] } = useCePamApprovalPolicies();
  const createPolicy = useCreateCePamApprovalPolicy();
  const deletePolicy = useDeleteCePamApprovalPolicy();

  const [backend, setBackend] = useState<"db" | "s3">(storage?.recordingStorageBackend ?? "db");
  const [bucket, setBucket] = useState(storage?.s3Bucket ?? "");
  const [endpoint, setEndpoint] = useState(storage?.s3Endpoint ?? "");
  const [region, setRegion] = useState(storage?.s3Region ?? "us-east-1");
  const [policyName, setPolicyName] = useState("");
  const [targetId, setTargetId] = useState("");

  return (
    <div
      className="mt-4 grid grid-cols-1 gap-4 border-t border-border pt-4 lg:grid-cols-2"
      data-testid="ce-pam-settings-and-policies"
    >
      <div className="flex flex-col gap-2 rounded-md border border-border p-3">
        <span className="text-sm font-medium">Recording Storage (DB / S3 / RustFS)</span>
        <div className="flex flex-wrap gap-2">
          <select
            className="h-9 rounded-md border border-border bg-container px-2 text-xs text-foreground"
            value={backend}
            onChange={(e) => setBackend(e.target.value as "db" | "s3")}
          >
            <option value="db">Database (Default)</option>
            <option value="s3">External S3 / RustFS</option>
          </select>
          <Input
            placeholder="S3 Bucket (e.g. pam-recordings)"
            value={bucket}
            onChange={(e) => setBucket(e.target.value)}
            className="w-48"
          />
          <Input
            placeholder="Endpoint (e.g. http://rustfs:9000)"
            value={endpoint}
            onChange={(e) => setEndpoint(e.target.value)}
            className="w-52"
          />
          <Input
            placeholder="Region"
            value={region}
            onChange={(e) => setRegion(e.target.value)}
            className="w-28"
          />
        </div>
        <div className="flex gap-2">
          <Button
            type="button"
            size="xs"
            variant="project"
            onClick={async () => {
              await upsertStorage.mutateAsync({
                recordingStorageBackend: backend,
                s3Bucket: bucket || null,
                s3Endpoint: endpoint || null,
                s3Region: region || null,
                s3ForcePathStyle: Boolean(endpoint)
              });
              createNotification({ text: "PAM recording storage settings saved.", type: "success" });
            }}
          >
            Save Storage
          </Button>
          <Button
            type="button"
            size="xs"
            variant="outline"
            onClick={async () => {
              const res = await testStorage.mutateAsync({
                s3Bucket: bucket,
                s3Endpoint: endpoint,
                s3Region: region
              });
              createNotification({
                text: res.message,
                type: res.ok ? "success" : "error"
              });
            }}
          >
            Test Connection
          </Button>
        </div>
      </div>

      <div className="flex flex-col gap-2 rounded-md border border-border p-3">
        <span className="text-sm font-medium">PAM Approval Policies ({approvalPolicies.length})</span>
        <div className="flex flex-wrap gap-2">
          <Input
            placeholder="Policy Name (e.g. Prod SSH 2-Person)"
            value={policyName}
            onChange={(e) => setPolicyName(e.target.value)}
            className="w-48"
          />
          <Input
            placeholder="Target Account/Resource UUID"
            value={targetId}
            onChange={(e) => setTargetId(e.target.value)}
            className="w-56"
          />
          <Button
            type="button"
            size="xs"
            variant="project"
            isDisabled={!policyName.trim() || !targetId.trim()}
            onClick={async () => {
              await createPolicy.mutateAsync({
                name: policyName.trim(),
                targetType: "account",
                targetId: targetId.trim(),
                approvalsRequired: 1
              });
              setPolicyName("");
              setTargetId("");
              createNotification({ text: "PAM approval policy created.", type: "success" });
            }}
          >
            Add Policy
          </Button>
        </div>
        <div className="space-y-1 text-xs">
          {approvalPolicies.map((pol) => (
            <div
              key={pol.id}
              className="flex items-center justify-between rounded border border-border px-2 py-1"
            >
              <span>
                {pol.name} ({pol.targetType}, req={pol.approvalsRequired}, maxTTL={pol.maxTtlMinutes}m)
              </span>
              <Button
                type="button"
                size="xs"
                variant="danger"
                onClick={() => deletePolicy.mutate(pol.id)}
              >
                Delete
              </Button>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
