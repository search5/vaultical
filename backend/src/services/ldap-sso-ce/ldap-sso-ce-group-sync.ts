import {
  EventResultStatus,
  parseEventPayload,
  runEventsConcurrentlyByKey,
  TEvent,
  TEventConsumer,
  TEventConsumerResult
} from "@app/domains/platform/events/ce/module";
import { TEventEmitter } from "@app/lib/knex/event-emitter";
import { logger } from "@app/lib/logger";

import { TLdapSsoCeDALFactory } from "./ldap-sso-ce-dal";
import { LdapGroupSyncRequestedEventV1, TLdapGroupSyncRequestedEventData } from "./ldap-sso-ce-events";
import { isGroupSyncDue } from "./ldap-sso-ce-sync-fns";

export const LDAP_CE_GROUP_SYNC_CONSUMER = "ce-ldap-group-sync";
const CONCURRENCY = 5;

export type TLdapGroupSyncSummary = {
  checked: number;
  added: number;
  removed: number;
  missingFromDirectory: number;
};

type TConsumerDep = {
  ldapSsoCeService: {
    syncGroups: (input: { orgId: string }) => Promise<TLdapGroupSyncSummary & { skipped: boolean }>;
  };
  recordSummary: (orgId: string, summary: TLdapGroupSyncSummary) => Promise<void>;
};

export const ldapGroupSyncConsumerFactory = ({
  ldapSsoCeService,
  recordSummary
}: TConsumerDep): TEventConsumer<TLdapGroupSyncRequestedEventData> => {
  const $handleEvent = async (event: TEvent): Promise<TEventConsumerResult> => {
    const parsed = parseEventPayload(event, LdapGroupSyncRequestedEventV1.data, "ldap group sync requested");
    if (parsed.failure) return parsed.failure;

    const { organizationId } = parsed.data;
    try {
      const { skipped, ...summary } = await ldapSsoCeService.syncGroups({ orgId: organizationId });
      if (!skipped) {
        try {
          await recordSummary(organizationId, summary);
        } catch (error) {
          logger.error(error, `ce-ldap: failed to record the group sync summary [orgId=${organizationId}]`);
        }
      }
      return { id: event.id, status: EventResultStatus.Delivered };
    } catch (error) {
      const message = error instanceof Error ? error.message : "Unknown error";
      logger.warn(`ce-ldap: group sync will retry [orgId=${organizationId}] [eventId=${event.id}]: ${message}`);
      return { id: event.id, status: EventResultStatus.Retry, error: message };
    }
  };

  return {
    name: LDAP_CE_GROUP_SYNC_CONSUMER,
    dataSchema: LdapGroupSyncRequestedEventV1.data,
    subscribesTo: (eventType) => eventType === LdapGroupSyncRequestedEventV1.type,
    handle: (events) =>
      runEventsConcurrentlyByKey(events, {
        keyOf: (event) => LdapGroupSyncRequestedEventV1.data.safeParse(event.data).data?.organizationId,
        concurrency: CONCURRENCY,
        handleEvent: $handleEvent
      })
  };
};

export const ldapGroupSyncSchedulerFactory = ({
  ldapSsoCeDAL,
  eventEmitter
}: {
  ldapSsoCeDAL: Pick<TLdapSsoCeDALFactory, "listPeriodicSyncCandidates">;
  eventEmitter: TEventEmitter;
}) => {
  const requestDueSyncs = async (now: Date): Promise<number> => {
    const candidates = await ldapSsoCeDAL.listPeriodicSyncCandidates();
    const due = candidates.filter((candidate) =>
      isGroupSyncDue({
        lastGroupSyncAt: candidate.lastGroupSyncAt,
        syncIntervalMinutes: candidate.syncIntervalMinutes,
        now
      })
    );
    if (due.length === 0) return 0;
    await eventEmitter.emit(
      due.map((candidate) => LdapGroupSyncRequestedEventV1.build({ organizationId: candidate.orgId }))
    );
    return due.length;
  };

  const requestSync = (orgId: string): Promise<void> =>
    eventEmitter.emit([LdapGroupSyncRequestedEventV1.build({ organizationId: orgId })]);

  return { requestDueSyncs, requestSync };
};
