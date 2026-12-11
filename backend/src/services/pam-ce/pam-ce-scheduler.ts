import { logger } from "@app/lib/logger";

import { runResourceHeartbeat } from "./pam-ce-broker";
import { TPamCeDALFactory } from "./pam-ce-dal";
import { runDiscoveryConnectorScan } from "./pam-ce-discovery";

export type TDiscoveryScanReport = {
  orgId: string;
  sourceId: string;
  discoveryType: string;
  status: "success" | "failed";
  discoveredCount?: number;
  errorMessage?: string;
};

type TPamCeSchedulerDeps = {
  pamCeDAL: TPamCeDALFactory;
  rotateDueAccount: (orgId: string, accountId: string) => Promise<void>;
  onDiscoveryScanned?: (scan: TDiscoveryScanReport) => Promise<void>;
};

export const createPamCeScheduler = ({ pamCeDAL, rotateDueAccount, onDiscoveryScanned }: TPamCeSchedulerDeps) => {
  const runHeartbeatSweep = async () => {
    const resources = await pamCeDAL.listAllResourcesForSweep();
    const results = await Promise.all(
      resources.map(async (resource) => {
        const result = await runResourceHeartbeat(resource);
        await pamCeDAL.updateResourceHealth(
          resource.orgId,
          resource.id,
          result.healthy ? "healthy" : "unhealthy",
          result.message
        );
        return result.healthy;
      })
    );
    const unhealthy = results.filter((ok) => !ok).length;
    return { checked: results.length, unhealthy };
  };

  const runRotationSweep = async () => {
    const dueAccounts = await pamCeDAL.listDueRotationAccounts(new Date());
    const outcomes = await Promise.all(
      dueAccounts.map(async (acc) => {
        try {
          await rotateDueAccount(acc.orgId, acc.id);
          return true;
        } catch (err) {
          logger?.warn(
            { err, orgId: acc.orgId, accountId: acc.id },
            "CE PAM scheduled rotation failed"
          );
          return false;
        }
      })
    );
    const rotated = outcomes.filter(Boolean).length;
    return { rotated, failed: outcomes.length - rotated };
  };

  const reportScan = async (scan: TDiscoveryScanReport) => {
    if (!onDiscoveryScanned) return;
    try {
      await onDiscoveryScanned(scan);
    } catch (err) {
      logger?.warn({ err, sourceId: scan.sourceId }, "CE PAM failed to record the discovery scan");
    }
  };

  const runDiscoverySweep = async () => {
    const activeSources = await pamCeDAL.listAllDiscoverySourcesForSweep();
    const counts = await Promise.all(
      activeSources.map(async (source) => {
        try {
          const result = await runDiscoveryConnectorScan(source.provider, source.config);
          await Promise.all(
            result.candidates.map((cand) =>
              pamCeDAL.upsertDiscoveredAsset({
                orgId: source.orgId,
                sourceId: source.id,
                externalId: cand.externalId,
                name: cand.name,
                resourceType: cand.resourceType,
                host: cand.host,
                port: cand.port,
                metadata: cand.metadata
              })
            )
          );
          await pamCeDAL.updateDiscoverySourceScanned(source.orgId, source.id);
          await reportScan({
            orgId: source.orgId,
            sourceId: source.id,
            discoveryType: source.provider,
            status: "success",
            discoveredCount: result.candidates.length
          });
          return { scanned: 1, discovered: result.candidates.length };
        } catch (err) {
          logger?.warn(
            { err, orgId: source.orgId, sourceId: source.id },
            "CE PAM scheduled discovery scan failed"
          );
          await reportScan({
            orgId: source.orgId,
            sourceId: source.id,
            discoveryType: source.provider,
            status: "failed",
            errorMessage: err instanceof Error ? err.message : "Scan failed"
          });
          return { scanned: 0, discovered: 0 };
        }
      })
    );
    return {
      scannedSources: counts.reduce((acc, c) => acc + c.scanned, 0),
      discoveredAssets: counts.reduce((acc, c) => acc + c.discovered, 0)
    };
  };

  return {
    runHeartbeatSweep,
    runRotationSweep,
    runDiscoverySweep
  };
};
