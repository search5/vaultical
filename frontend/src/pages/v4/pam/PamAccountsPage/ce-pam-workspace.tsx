import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Alert } from "@infisical/cipher/ui/alert";
import { Badge } from "@infisical/cipher/ui/badge";
import { Button } from "@infisical/cipher/ui/button";
import { Field } from "@infisical/cipher/ui/field";
import { Input } from "@infisical/cipher/ui/input";
import { Stack } from "@infisical/cipher/ui/layout";
import { SettingsCard } from "@infisical/cipher/ui/settings-card";
import { toast } from "@infisical/cipher/ui/sonner";

import type { TCePamResourceType } from "@app/hooks/api/pamCe";

import { useV4Adapter } from "../../data/adapters";
import { CePamWebTerminalV4 } from "./ce-pam-web-terminal";

export const CePamWorkspace = () => {
  const { t } = useTranslation();
  const pam = useV4Adapter("pam");

  const { data: resourcesData } = pam.useCeResources();
  const resources = resourcesData?.resources ?? [];
  const activeRecordingBackend = resourcesData?.activeRecordingBackend ?? "db";
  const { data: accounts = [] } = pam.useCeAccounts();
  const { data: accessRequests = [] } = pam.useCeAccessRequests();
  const { data: sessions = [] } = pam.useCeSessions();
  const { data: discovery } = pam.useCeDiscovery();
  const { data: posturePolicies = [] } = pam.useCePosturePolicies();

  const createResource = pam.useCreateCeResource();
  const heartbeatResource = pam.useHeartbeatCeResource();
  const createAccount = pam.useCreateCeAccount();
  const rotateAccount = pam.useRotateCeAccount();
  const createRequest = pam.useCreateCeAccessRequest();
  const reviewRequest = pam.useReviewCeAccessRequest();
  const issueTicket = pam.useIssueCeSessionTicket();
  const terminateSession = pam.useTerminateCeSession();
  const executeSql = pam.useExecuteCeSql();
  const createDiscovery = pam.useCreateCeDiscoverySource();
  const scanDiscovery = pam.useScanCeDiscoverySource();
  const importAsset = pam.useImportCeDiscoveredAsset();
  const createPosture = pam.useCreateCePosturePolicy();
  const deletePosture = pam.useDeleteCePosturePolicy();

  const [resName, setResName] = useState("");
  const [resType, setResType] = useState<TCePamResourceType>("postgres");
  const [resHost, setResHost] = useState("");
  const [resPort, setResPort] = useState("5432");
  const [accName, setAccName] = useState("");
  const [accUsername, setAccUsername] = useState("");
  const [accPassword, setAccPassword] = useState("");
  const [reqJustification, setReqJustification] = useState("");
  const [selectedSessionId, setSelectedSessionId] = useState("");
  const [activeTerminal, setActiveTerminal] = useState<{
    sessionId: string;
    ticket: string;
    protocol: "ssh" | "rdp";
  } | null>(null);
  const [sqlText, setSqlText] = useState("SELECT current_user;");
  const [sqlOutput, setSqlOutput] = useState<string | null>(null);
  const [postureName, setPostureName] = useState("");

  return (
    <Stack gap={16} data-testid="ce-pam-workspace">
      <SettingsCard
        title={t("ce.pam.title", { defaultValue: "CE Privileged Access Manager (PAM)" })}
        description={t("ce.pam.description", {
          defaultValue:
            "Zero-standing-privilege vaulting, JIT approvals, web & native session brokering, encrypted recordings, discovery, and device posture."
        })}
        badges={
          <Badge tone="ok" data-testid="ce-pam-storage-badge">
            {t("ce.pam.recordingBackend", {
              backend: activeRecordingBackend.toUpperCase(),
              defaultValue: "Recording: {{backend}}"
            })}
          </Badge>
        }
      >
        <Stack gap={16}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
            <Field label="Resource Name">
              <Input value={resName} onChange={(e) => setResName(e.target.value)} />
            </Field>
            <Field label="Host">
              <Input value={resHost} onChange={(e) => setResHost(e.target.value)} />
            </Field>
            <Field label="Type">
              <select
                aria-label="Resource Type"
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
              </select>
            </Field>
            <Field label="Port">
              <Input value={resPort} onChange={(e) => setResPort(e.target.value)} />
            </Field>
          </div>
          <div>
            <Button
              type="button"
              variant="accent"
              disabled={!resName.trim() || !resHost.trim() || createResource.isPending}
              onClick={async () => {
                await createResource.mutateAsync({
                  name: resName.trim(),
                  resourceType: resType,
                  host: resHost.trim(),
                  port: Number.parseInt(resPort, 10) || 5432
                });
                setResName("");
                setResHost("");
                toast.success("PAM resource created.");
              }}
            >
              {t("ce.pam.createResourceBtn", { defaultValue: "Create Resource" })}
            </Button>
          </div>

          {resources.map((r) => (
            <div key={r.id} style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
              <span>
                {r.name} ({r.resourceType}) — {r.host}:{r.port} [{r.healthStatus}]
              </span>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={async () => {
                  const res = await heartbeatResource.mutateAsync(r.id);
                  toast.success(`${res.healthy ? "Healthy" : "Unhealthy"} (${res.latencyMs}ms)`);
                }}
              >
                Heartbeat
              </Button>
            </div>
          ))}

          {resources.length > 0 && (
            <Stack gap={8}>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 8 }}>
                <Input
                  placeholder="Account Name"
                  value={accName}
                  onChange={(e) => setAccName(e.target.value)}
                />
                <Input
                  placeholder="Username"
                  value={accUsername}
                  onChange={(e) => setAccUsername(e.target.value)}
                />
                <Input
                  type="password"
                  placeholder="Password"
                  value={accPassword}
                  onChange={(e) => setAccPassword(e.target.value)}
                />
              </div>
              <Button
                type="button"
                variant="outline"
                disabled={!accName.trim() || !accUsername.trim()}
                onClick={async () => {
                  await createAccount.mutateAsync({
                    resourceId: resources[0].id,
                    name: accName.trim(),
                    username: accUsername.trim(),
                    credentials: { password: accPassword }
                  });
                  setAccName("");
                  setAccUsername("");
                  setAccPassword("");
                  toast.success("PAM account vaulted.");
                }}
              >
                {t("ce.pam.vaultAccountBtn", { defaultValue: "Vault Account" })}
              </Button>
            </Stack>
          )}

          {accounts.map((acc) => (
            <div key={acc.id} style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
              <span>
                {acc.name} ({acc.username})
              </span>
              <div style={{ display: "flex", gap: 8 }}>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={async () => {
                    await rotateAccount.mutateAsync({ id: acc.id, skipRemoteUpdate: true });
                    toast.success("Credentials rotated.");
                  }}
                >
                  Rotate
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="accent"
                  onClick={async () => {
                    const res = await issueTicket.mutateAsync({
                      accountId: acc.id,
                      enableNativeTcp: false
                    });
                    setSelectedSessionId(res.session.id);
                    if (res.session.protocol === "ssh" || res.session.protocol === "rdp") {
                      setActiveTerminal({
                        sessionId: res.session.id,
                        ticket: res.ticket,
                        protocol: res.session.protocol
                      });
                    } else {
                      setActiveTerminal(null);
                    }
                    toast.success("PAM session started.");
                  }}
                >
                  Web Connect
                </Button>
              </div>
            </div>
          ))}

          {accounts.length > 0 && (
            <div style={{ display: "flex", gap: 8 }}>
              <Input
                placeholder="JIT Request justification"
                value={reqJustification}
                onChange={(e) => setReqJustification(e.target.value)}
              />
              <Button
                type="button"
                variant="outline"
                disabled={!reqJustification.trim()}
                onClick={async () => {
                  await createRequest.mutateAsync({
                    accountId: accounts[0].id,
                    justification: reqJustification.trim(),
                    ttlMinutes: 30
                  });
                  setReqJustification("");
                  toast.success("JIT access request submitted.");
                }}
              >
                Request Access
              </Button>
            </div>
          )}

          {accessRequests.map((req) => (
            <div key={req.id} style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
              <span>
                [{req.status}] {req.justification}
              </span>
              {req.status === "pending" && req.canReview && (
                <Button
                  type="button"
                  size="sm"
                  variant="accent"
                  onClick={async () => {
                    await reviewRequest.mutateAsync({ id: req.id, decision: "approve" });
                  }}
                >
                  Approve
                </Button>
              )}
            </div>
          ))}

          {sessions.map((s) => (
            <div key={s.id} style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
              <span>
                Session {s.id.slice(0, 8)} ({s.protocol}) — {s.status}
              </span>
              {s.status === "active" && (
                <Button
                  type="button"
                  size="sm"
                  variant="destructive"
                  onClick={async () => {
                    await terminateSession.mutateAsync(s.id);
                  }}
                >
                  Terminate
                </Button>
              )}
            </div>
          ))}

          {activeTerminal && (
            <CePamWebTerminalV4
              key={activeTerminal.sessionId}
              sessionId={activeTerminal.sessionId}
              ticket={activeTerminal.ticket}
              protocol={activeTerminal.protocol}
              onDisconnect={() => setActiveTerminal(null)}
            />
          )}

          {selectedSessionId && (
            <Stack gap={8}>
              <Input value={sqlText} onChange={(e) => setSqlText(e.target.value)} />
              <Button
                type="button"
                variant="accent"
                onClick={async () => {
                  const res = await executeSql.mutateAsync({
                    sessionId: selectedSessionId,
                    sql: sqlText
                  });
                  setSqlOutput(JSON.stringify(res.rows));
                }}
              >
                Execute SQL
              </Button>
              {sqlOutput && (
                <Alert tone="ok" title="SQL Result">
                  {sqlOutput}
                </Alert>
              )}
            </Stack>
          )}

          <div style={{ display: "flex", gap: 8 }}>
            <Input
              placeholder="New Device Posture Policy"
              value={postureName}
              onChange={(e) => setPostureName(e.target.value)}
            />
            <Button
              type="button"
              variant="outline"
              disabled={!postureName.trim()}
              onClick={async () => {
                await createPosture.mutateAsync({
                  name: postureName.trim(),
                  isActive: true,
                  rules: { requireDiskEncryption: true }
                });
                setPostureName("");
                toast.success("Posture policy created.");
              }}
            >
              Add Posture Policy
            </Button>
            <Button
              type="button"
              variant="outline"
              onClick={async () => {
                const src = await createDiscovery.mutateAsync({
                  name: "Quick Scan",
                  provider: "network",
                  config: { targets: [] }
                });
                await scanDiscovery.mutateAsync(src.id);
                toast.success("Discovery scan completed.");
              }}
            >
              Quick Discovery
            </Button>
          </div>

          {posturePolicies.map((pol) => (
            <div key={pol.id} style={{ display: "flex", justifyContent: "space-between" }}>
              <span>{pol.name}</span>
              <Button
                type="button"
                size="sm"
                variant="destructive"
                onClick={async () => {
                  await deletePosture.mutateAsync(pol.id);
                }}
              >
                Delete
              </Button>
            </div>
          ))}

          {(discovery?.assets ?? []).map((asset) => (
            <div key={asset.id} style={{ display: "flex", justifyContent: "space-between" }}>
              <span>
                {asset.name} ({asset.host}:{asset.port}) — {asset.status}
              </span>
              {asset.status === "discovered" && (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={async () => {
                    await importAsset.mutateAsync(asset.id);
                  }}
                >
                  Import
                </Button>
              )}
            </div>
          ))}
        </Stack>
      </SettingsCard>
    </Stack>
  );
};
