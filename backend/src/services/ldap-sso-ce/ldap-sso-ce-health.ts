import crypto from "node:crypto";

import { TEventEmitter } from "@app/lib/knex/event-emitter";
import { logger } from "@app/lib/logger";

import { TLdapSsoCeDALFactory } from "./ldap-sso-ce-dal";

export const LDAP_CONNECTION_RESOURCE_TYPE = "ldap.connection";
export const LDAP_CONNECTION_HEALTH_FAILED_EVENT = "ldap.connection.health-failed";

const MAX_ERROR_LENGTH = 500;

export type TLdapProbeResult = { ok: true } | { ok: false; error: string };

type TMonitorDep = {
  ldapSsoCeDAL: Pick<TLdapSsoCeDALFactory, "listActiveHealthTargets" | "recordHealth">;
  ldapSsoCeService: { probeConnection: (input: { orgId: string }) => Promise<TLdapProbeResult> };
  eventEmitter: TEventEmitter;
};

export const ldapHealthMonitorFactory = ({ ldapSsoCeDAL, ldapSsoCeService, eventEmitter }: TMonitorDep) => {
  const runAll = async (now: Date): Promise<void> => {
    const targets = await ldapSsoCeDAL.listActiveHealthTargets();
    await Promise.all(
      targets.map(async (target) => {
        try {
          const result = await ldapSsoCeService.probeConnection({ orgId: target.orgId });
          const error = result.ok ? null : result.error.slice(0, MAX_ERROR_LENGTH);
          await ldapSsoCeDAL.recordHealth(target.orgId, {
            status: result.ok ? "healthy" : "failed",
            checkedAt: now,
            error
          });
          if (!result.ok && target.healthStatus !== "failed") {
            await eventEmitter.emit([
              {
                id: crypto.randomUUID(),
                type: LDAP_CONNECTION_HEALTH_FAILED_EVENT,
                data: {
                  orgId: target.orgId,
                  resourceType: LDAP_CONNECTION_RESOURCE_TYPE,
                  resourceId: target.configId,
                  targetIds: [target.configId],
                  error,
                  checkedAt: now.toISOString()
                }
              }
            ]);
          }
        } catch (err) {
          logger.error(err, `ce-ldap: health check failed to run [orgId=${target.orgId}]`);
        }
      })
    );
  };

  return { runAll };
};
