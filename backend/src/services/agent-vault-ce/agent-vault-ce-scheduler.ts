import { logger } from "@app/lib/logger";

import { TAgentVaultCeDALFactory } from "./agent-vault-ce-dal";

type TSchedulerDeps = {
  agentVaultCeDAL: TAgentVaultCeDALFactory;
  refreshOAuthToken: (connectionId: string, userId: string) => Promise<void>;
};

export const createAgentVaultCeScheduler = ({
  agentVaultCeDAL,
  refreshOAuthToken
}: TSchedulerDeps) => {
  const runSessionCleanupSweep = async () => {
    const cutoff = new Date(Date.now() - 24 * 60 * 60 * 1000);
    return agentVaultCeDAL.purgeExpiredSessionsAndDelegations(cutoff);
  };

  const runOAuthRefreshSweep = async () => {
    const fiveMinFromNow = new Date(Date.now() + 5 * 60 * 1000);
    const expiring = await agentVaultCeDAL.listExpiringOAuthTokens(fiveMinFromNow);
    const results = await Promise.all(
      expiring.map(async (tok) => {
        try {
          await refreshOAuthToken(tok.connectionId, tok.userId);
          return true;
        } catch (err) {
          logger?.warn(
            { err, connectionId: tok.connectionId, userId: tok.userId },
            "CE Agent Vault scheduled OAuth token refresh failed"
          );
          return false;
        }
      })
    );
    const refreshed = results.filter(Boolean).length;
    return { refreshed, failed: results.length - refreshed };
  };

  return {
    runSessionCleanupSweep,
    runOAuthRefreshSweep
  };
};
