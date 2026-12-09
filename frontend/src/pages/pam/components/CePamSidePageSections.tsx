import { useState } from "react";

import { createNotification } from "@app/components/notifications";
import {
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
  TCePamResourceType,
  useCePamDiscovery,
  useCePamPosturePolicies,
  useCePamSessions,
  useCePamTemplates,
  useCreateCePamDiscoverySource,
  useCreateCePamPosturePolicy,
  useCreateCePamTemplate,
  useDeleteCePamPosturePolicy,
  useDeleteCePamTemplate,
  useImportCePamDiscoveredAsset,
  useScanCePamDiscoverySource
} from "@app/hooks/api/pamCe";

export const CePamTemplatesSection = () => {
  const { data: templates = [] } = useCePamTemplates();
  const createTemplate = useCreateCePamTemplate();
  const deleteTemplate = useDeleteCePamTemplate();
  const [name, setName] = useState("");
  const [resourceType, setResourceType] = useState<TCePamResourceType>("postgres");
  const [rotationDays, setRotationDays] = useState("30");

  return (
    <Card className="mt-6" data-testid="ce-pam-templates-section">
      <CardHeader>
        <CardTitle>CE PAM Account Templates</CardTitle>
        <CardDescription>
          Reusable governance templates for default port, rotation cadence, and max session TTL.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="flex flex-wrap gap-2">
          <Input
            placeholder="Template name (e.g. Prod DB Standard)"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="w-64"
            data-testid="ce-pam-tpl-name"
          />
          <select
            aria-label="Template Resource Type"
            className="rounded-md border border-border bg-mineshaft-800 px-2 py-1.5 text-sm"
            value={resourceType}
            onChange={(e) => setResourceType(e.target.value as TCePamResourceType)}
            data-testid="ce-pam-tpl-type"
          >
            <option value="postgres">PostgreSQL</option>
            <option value="mysql">MySQL / MariaDB</option>
            <option value="redis">Redis</option>
            <option value="mongodb">MongoDB</option>
            <option value="mssql">MSSQL</option>
            <option value="clickhouse">ClickHouse</option>
            <option value="cubrid">CUBRID</option>
            <option value="kubernetes">Kubernetes</option>
            <option value="ssh">SSH</option>
            <option value="rdp">RDP</option>
            <option value="web">Web</option>
          </select>
          <Input
            placeholder="Rotation days"
            value={rotationDays}
            onChange={(e) => setRotationDays(e.target.value)}
            className="w-28"
          />
          <Button
            type="button"
            size="sm"
            variant="project"
            isDisabled={!name.trim() || createTemplate.isPending}
            data-testid="ce-pam-tpl-create-btn"
            onClick={async () => {
              await createTemplate.mutateAsync({
                name: name.trim(),
                resourceType,
                authType: "password",
                defaultRotationIntervalDays: Number.parseInt(rotationDays, 10) || 30,
                defaultMaxSessionTtlMinutes: 60
              });
              setName("");
              createNotification({ text: "PAM account template created.", type: "success" });
            }}
          >
            Create Template
          </Button>
        </div>

        <div className="flex flex-col gap-1.5" data-testid="ce-pam-tpl-list">
          {templates.map((tpl) => (
            <div
              key={tpl.id}
              className="flex items-center justify-between rounded border border-border px-3 py-2 text-sm"
            >
              <div className="flex items-center gap-2">
                <span className="font-medium">{tpl.name}</span>
                <Badge variant="neutral">{tpl.resourceType}</Badge>
                <span className="text-xs text-muted">
                  Rotate: {tpl.defaultRotationIntervalDays ?? 30}d | Max TTL:{" "}
                  {tpl.defaultMaxSessionTtlMinutes}m
                </span>
              </div>
              <Button
                type="button"
                size="xs"
                variant="danger"
                onClick={() => deleteTemplate.mutate(tpl.id)}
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

export const CePamDiscoverySection = () => {
  const { data: discovery } = useCePamDiscovery();
  const createSource = useCreateCePamDiscoverySource();
  const scanSource = useScanCePamDiscoverySource();
  const importAsset = useImportCePamDiscoveredAsset();
  const [name, setName] = useState("");
  const [provider, setProvider] = useState<"network" | "ldap" | "kubernetes" | "aws" | "gcp">(
    "network"
  );
  const [target, setTarget] = useState("ce-db:5432");

  const handleCreateAndScan = async () => {
    let config: Record<string, unknown> = {};
    if (provider === "network") {
      const [host, portStr] = target.split(":");
      config = {
        targets: [{ host: host || "ce-db", port: Number.parseInt(portStr || "5432", 10) || 5432 }]
      };
    } else if (provider === "ldap") {
      config = {
        url: target,
        bindDn: "cn=admin,dc=example,dc=org",
        bindPassword: "OpenLdapAdminPass123!",
        searchBase: "dc=example,dc=org"
      };
    } else if (provider === "kubernetes") {
      config = { apiServer: target };
    } else if (provider === "aws") {
      config = { region: "us-east-1", endpoint: target };
    } else {
      config = { projectId: target };
    }
    const created = await createSource.mutateAsync({
      name: name.trim() || `${provider}-scan`,
      provider,
      config
    });
    await scanSource.mutateAsync(created.id);
    setName("");
    createNotification({ text: "Discovery scan completed.", type: "success" });
  };

  return (
    <Card className="mt-6" data-testid="ce-pam-discovery-page-section">
      <CardHeader>
        <CardTitle>CE PAM Multi-Connector Discovery</CardTitle>
        <CardDescription>
          Discover unmanaged infrastructure via Network TCP, LDAP, Kubernetes, AWS, or GCP connectors.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="flex flex-wrap gap-2">
          <Input
            placeholder="Source name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="w-48"
            data-testid="ce-pam-disc-page-name"
          />
          <select
            aria-label="Discovery Provider"
            className="rounded-md border border-border bg-mineshaft-800 px-2 py-1.5 text-sm"
            value={provider}
            onChange={(e) =>
              setProvider(e.target.value as "network" | "ldap" | "kubernetes" | "aws" | "gcp")
            }
            data-testid="ce-pam-disc-page-provider"
          >
            <option value="network">Network TCP</option>
            <option value="ldap">LDAP / Active Directory</option>
            <option value="kubernetes">Kubernetes Services</option>
            <option value="aws">AWS RDS / EC2</option>
            <option value="gcp">GCP Cloud SQL</option>
          </select>
          <Input
            placeholder="host:port or ldap://ce-openldap:1389"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            className="w-72"
            data-testid="ce-pam-disc-page-target"
          />
          <Button
            type="button"
            size="sm"
            variant="project"
            isPending={createSource.isPending || scanSource.isPending}
            data-testid="ce-pam-disc-page-scan-btn"
            onClick={async () => {
              await handleCreateAndScan();
            }}
          >
            Create &amp; Scan
          </Button>
        </div>

        <div className="flex flex-col gap-1.5" data-testid="ce-pam-disc-page-assets">
          {(discovery?.assets ?? []).slice(0, 15).map((asset) => (
            <div
              key={asset.id}
              className="flex items-center justify-between rounded border border-border px-3 py-2 text-xs"
            >
              <span>
                {asset.name} ({asset.host}:{asset.port}) — <Badge variant="neutral">{asset.status}</Badge>
              </span>
              {asset.status === "discovered" && (
                <Button
                  type="button"
                  size="xs"
                  variant="outline"
                  onClick={() => importAsset.mutate(asset.id)}
                >
                  Import
                </Button>
              )}
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
};

export const CePamAuditReportsSection = () => {
  const { data: sessions = [] } = useCePamSessions();

  return (
    <Card className="mt-6" data-testid="ce-pam-audit-section">
      <CardHeader className="flex flex-row items-center justify-between">
        <div>
          <CardTitle>CE PAM Session Audit &amp; Compliance Reports</CardTitle>
          <CardDescription>
            Review privileged sessions and export CSV or JSON compliance reports.
          </CardDescription>
        </div>
        <div className="flex gap-2">
          <a
            href="/api/v1/ce/pam/reports/sessions?format=csv"
            target="_blank"
            rel="noreferrer"
            className="rounded border border-border px-3 py-1.5 text-xs hover:bg-mineshaft-700"
            data-testid="ce-pam-export-csv-link"
          >
            Export CSV
          </a>
          <a
            href="/api/v1/ce/pam/reports/sessions?format=json"
            target="_blank"
            rel="noreferrer"
            className="rounded border border-border px-3 py-1.5 text-xs hover:bg-mineshaft-700"
            data-testid="ce-pam-export-json-link"
          >
            Export JSON
          </a>
        </div>
      </CardHeader>
      <CardContent>
        <div className="flex flex-col gap-1.5 text-xs" data-testid="ce-pam-audit-sessions-list">
          {sessions.slice(0, 20).map((s) => (
            <div
              key={s.id}
              className="flex items-center justify-between rounded border border-border px-3 py-2 font-mono"
            >
              <div className="flex items-center gap-2">
                <Badge variant={s.status === "active" ? "success" : "neutral"}>{s.status}</Badge>
                <Badge variant="neutral">{s.protocol}</Badge>
                <span>{s.id.slice(0, 8)}</span>
              </div>
              <span className="text-muted">{new Date(s.startedAt).toLocaleString()}</span>
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
};

export const CePamPostureSection = () => {
  const { data: policies = [] } = useCePamPosturePolicies();
  const createPolicy = useCreateCePamPosturePolicy();
  const deletePolicy = useDeleteCePamPosturePolicy();
  const [name, setName] = useState("");

  return (
    <Card className="mt-6" data-testid="ce-pam-posture-page-section">
      <CardHeader>
        <CardTitle>CE PAM Device Posture Policies</CardTitle>
        <CardDescription>
          Enforce endpoint compliance (OS, disk encryption, firewall, mTLS) before issuing PAM session tickets.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="flex gap-2">
          <Input
            placeholder="Policy name (e.g. Corp Disk Encryption)"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="w-72"
            data-testid="ce-pam-posture-page-input"
          />
          <Button
            type="button"
            size="sm"
            variant="project"
            isDisabled={!name.trim() || createPolicy.isPending}
            data-testid="ce-pam-posture-page-add-btn"
            onClick={async () => {
              await createPolicy.mutateAsync({
                name: name.trim(),
                isActive: true,
                rules: { requireDiskEncryption: true, requireFirewall: true }
              });
              setName("");
              createNotification({ text: "Device posture policy added.", type: "success" });
            }}
          >
            Add Policy
          </Button>
        </div>
        <div className="flex flex-col gap-1.5">
          {policies.map((p) => (
            <div
              key={p.id}
              className="flex items-center justify-between rounded border border-border px-3 py-2 text-xs"
            >
              <span>{p.name}</span>
              <Button
                type="button"
                size="xs"
                variant="danger"
                onClick={() => deletePolicy.mutate(p.id)}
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
