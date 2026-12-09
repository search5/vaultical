import ldap from "@infisical/ldapjs";

import { probeTcpPort } from "./pam-ce-broker";
import { TPamDiscoveryProvider, TPamResourceType } from "./pam-ce-types";

export type TDiscoveredCandidate = {
  externalId: string;
  name: string;
  resourceType: TPamResourceType;
  host: string;
  port: number;
  metadata: Record<string, unknown>;
};

const inferTypeFromPort = (port: number): TPamResourceType => {
  switch (port) {
    case 5432:
      return "postgres";
    case 3306:
      return "mysql";
    case 6379:
      return "redis";
    case 27017:
      return "mongodb";
    case 1433:
      return "mssql";
    case 8123:
    case 9000:
      return "clickhouse";
    case 33000:
    case 30000:
      return "cubrid";
    case 6443:
      return "kubernetes";
    case 3389:
      return "rdp";
    case 22:
    case 2222:
      return "ssh";
    default:
      return "web";
  }
};

const inferGcpSqlEngine = (version: string): { resourceType: TPamResourceType; port: number } => {
  const upper = version.toUpperCase();
  if (upper.includes("MYSQL")) return { resourceType: "mysql", port: 3306 };
  if (upper.includes("SQLSERVER")) return { resourceType: "mssql", port: 1433 };
  return { resourceType: "postgres", port: 5432 };
};

const searchLdapEntries = (
  url: string,
  bindDn: string,
  bindPassword: string,
  searchBase: string,
  searchFilter: string
): Promise<Array<{ dn: string; cn: string; host: string }>> =>
  new Promise((resolve, reject) => {
    const client = ldap.createClient({ url, timeout: 5000, connectTimeout: 5000 });
    const entries: Array<{ dn: string; cn: string; host: string }> = [];
    const finish = (err?: Error) => {
      client.unbind(() => {});
      if (err) reject(err);
      else resolve(entries);
    };
    client.on("error", (err: unknown) =>
      finish(err instanceof Error ? err : new Error(String(err)))
    );

    const runSearch = () => {
      client.search(
        searchBase,
        { scope: "sub", filter: searchFilter, sizeLimit: 100 },
        (searchErr, res) => {
          if (searchErr) {
            finish(searchErr);
            return;
          }
          res.on("searchEntry", (rawEntry: unknown) => {
            const entry = rawEntry as {
              dn?: unknown;
              pojo?: { attributes?: Array<{ type: string; values?: string[] }> };
            };
            const dn = String(entry.dn ?? "");
            const attrs = entry.pojo?.attributes ?? [];
            const cnAttr = attrs.find((a) => a.type.toLowerCase() === "cn")?.values?.[0];
            const ipAttr = attrs.find((a) => a.type.toLowerCase() === "iphostnumber")?.values?.[0];
            const cn = cnAttr || dn;
            entries.push({ dn, cn, host: ipAttr || cn });
          });
          res.on("error", (err: Error & { code?: number }) => {
            if (err.name === "SizeLimitExceededError" || err.code === 4) {
              finish();
              return;
            }
            finish(err);
          });
          res.on("end", () => finish());
        }
      );
    };

    if (bindDn) {
      client.bind(bindDn, bindPassword, (bindErr) => {
        if (bindErr) {
          finish(bindErr);
          return;
        }
        runSearch();
      });
    } else {
      runSearch();
    }
  });

export const runDiscoveryConnectorScan = async (
  provider: TPamDiscoveryProvider,
  config: Record<string, unknown>
): Promise<{ scannedCount: number; candidates: TDiscoveredCandidate[] }> => {
  if (provider === "ldap") {
    const url = typeof config.url === "string" ? config.url.trim() : "";
    const bindDn = typeof config.bindDn === "string" ? config.bindDn.trim() : "";
    const bindPassword = typeof config.bindPassword === "string" ? config.bindPassword : "";
    const searchBase = typeof config.searchBase === "string" ? config.searchBase.trim() : "";
    const searchFilter =
      typeof config.searchFilter === "string" && config.searchFilter.trim()
        ? config.searchFilter.trim()
        : "(|(objectClass=device)(objectClass=ipHost)(objectClass=inetOrgPerson))";
    if (!url || !searchBase) return { scannedCount: 0, candidates: [] };

    const entries = await searchLdapEntries(url, bindDn, bindPassword, searchBase, searchFilter);
    const candidates: TDiscoveredCandidate[] = entries.map((entry) => ({
      externalId: `ldap:${entry.dn}`,
      name: `LDAP ${entry.cn}`,
      resourceType: "ssh",
      host: entry.host,
      port: 22,
      metadata: { dn: entry.dn, provider: "ldap" }
    }));
    return { scannedCount: entries.length, candidates };
  }

  if (provider === "kubernetes") {
    const apiServer =
      typeof config.apiServer === "string" ? config.apiServer.replace(/\/+$/, "") : "";
    const token = typeof config.token === "string" ? config.token : "";
    const namespace = typeof config.namespace === "string" ? config.namespace.trim() : "";
    if (!apiServer) return { scannedCount: 0, candidates: [] };

    const path = namespace
      ? `/api/v1/namespaces/${encodeURIComponent(namespace)}/services`
      : "/api/v1/services";
    const headers: Record<string, string> = { Accept: "application/json" };
    if (token) headers.Authorization = token.startsWith("Bearer ") ? token : `Bearer ${token}`;
    const resp = await fetch(`${apiServer}${path}`, { headers });
    if (!resp.ok) return { scannedCount: 0, candidates: [] };
    const body = (await resp.json()) as {
      items?: Array<{
        metadata?: { name?: string; namespace?: string; uid?: string };
        spec?: { clusterIP?: string; ports?: Array<{ port: number; name?: string }> };
      }>;
    };
    const items = body.items ?? [];
    const candidates: TDiscoveredCandidate[] = items.map((svc) => {
      const svcName = svc.metadata?.name || "service";
      const svcNs = svc.metadata?.namespace || "default";
      const host = `${svcName}.${svcNs}.svc.cluster.local`;
      const firstPort = svc.spec?.ports?.[0]?.port ?? 443;
      return {
        externalId: `k8s:${svc.metadata?.uid || `${svcNs}/${svcName}`}`,
        name: `K8s ${svcNs}/${svcName}`,
        resourceType: inferTypeFromPort(firstPort),
        host,
        port: firstPort,
        metadata: { namespace: svcNs, clusterIP: svc.spec?.clusterIP, provider: "kubernetes" }
      };
    });
    return { scannedCount: items.length, candidates };
  }

  if (provider === "aws") {
    const endpoint = typeof config.endpoint === "string" ? config.endpoint.replace(/\/+$/, "") : "";
    const region = typeof config.region === "string" ? config.region : "us-east-1";
    const instances = Array.isArray(config.instances)
      ? (config.instances as Array<{
          id?: string;
          name?: string;
          host?: string;
          port?: number;
          engine?: string;
        }>)
      : [];
    if (endpoint) {
      const resp = await fetch(endpoint, { headers: { Accept: "application/json" } });
      if (resp.ok) {
        const data = (await resp.json()) as {
          DBInstances?: Array<{
            DBInstanceIdentifier?: string;
            Engine?: string;
            Endpoint?: { Address?: string; Port?: number };
          }>;
        };
        const list = data.DBInstances ?? [];
        return {
          scannedCount: list.length,
          candidates: list
            .filter((d) => d.Endpoint?.Address)
            .map((d) => {
              const port = d.Endpoint?.Port ?? 5432;
              return {
                externalId: `aws:rds:${region}:${d.DBInstanceIdentifier}`,
                name: `AWS RDS ${d.DBInstanceIdentifier}`,
                resourceType: inferTypeFromPort(port),
                host: d.Endpoint!.Address!,
                port,
                metadata: { region, engine: d.Engine, provider: "aws" }
              };
            })
        };
      }
    }
    const candidates: TDiscoveredCandidate[] = instances
      .filter((i) => i.host)
      .map((i, idx) => {
        const port = i.port ?? 5432;
        return {
          externalId: `aws:${region}:${i.id || idx}`,
          name: i.name || `AWS ${i.host}`,
          resourceType: inferTypeFromPort(port),
          host: i.host!,
          port,
          metadata: { region, engine: i.engine, provider: "aws" }
        };
      });
    return { scannedCount: candidates.length, candidates };
  }

  if (provider === "gcp") {
    const projectId = typeof config.projectId === "string" ? config.projectId.trim() : "";
    const accessToken = typeof config.accessToken === "string" ? config.accessToken.trim() : "";
    let endpoint = "";
    if (typeof config.endpoint === "string" && config.endpoint.trim()) {
      endpoint = config.endpoint.trim();
    } else if (projectId) {
      endpoint = `https://sqladmin.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/instances`;
    }
    if (!endpoint) return { scannedCount: 0, candidates: [] };
    const headers: Record<string, string> = { Accept: "application/json" };
    if (accessToken) headers.Authorization = `Bearer ${accessToken}`;
    const resp = await fetch(endpoint, { headers });
    if (!resp.ok) return { scannedCount: 0, candidates: [] };
    const data = (await resp.json()) as {
      items?: Array<{
        name?: string;
        databaseVersion?: string;
        ipAddresses?: Array<{ ipAddress?: string }>;
      }>;
    };
    const items = data.items ?? [];
    const candidates: TDiscoveredCandidate[] = [];
    for (const inst of items) {
      const ip = inst.ipAddresses?.[0]?.ipAddress;
      if (!ip) continue;
      const { resourceType, port } = inferGcpSqlEngine(inst.databaseVersion || "");
      candidates.push({
        externalId: `gcp:sql:${projectId}:${inst.name}`,
        name: `GCP Cloud SQL ${inst.name}`,
        resourceType,
        host: ip,
        port,
        metadata: { projectId, databaseVersion: inst.databaseVersion, provider: "gcp" }
      });
    }
    return { scannedCount: items.length, candidates };
  }

  const targets = Array.isArray(config.targets)
    ? (config.targets as Array<{
        host: string;
        port: number;
        resourceType?: TPamResourceType;
        name?: string;
      }>)
    : [];
  const probed = await Promise.all(
    targets.slice(0, 50).map(async (target) => {
      const probe = await probeTcpPort(target.host, target.port, 3000);
      return { target, probe };
    })
  );
  const candidates: TDiscoveredCandidate[] = probed
    .filter(({ probe }) => probe.ok)
    .map(({ target, probe }) => ({
      externalId: `${target.host}:${target.port}`,
      name: target.name || `Discovered ${target.host}:${target.port}`,
      resourceType: target.resourceType || inferTypeFromPort(target.port),
      host: target.host,
      port: target.port,
      metadata: { latencyMs: probe.latencyMs, provider: "network" }
    }));
  return { scannedCount: targets.length, candidates };
};
