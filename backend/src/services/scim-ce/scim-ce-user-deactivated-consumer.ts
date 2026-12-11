import {
  EventResultStatus,
  parseEventPayload,
  runEventsConcurrentlyByKey,
  TEvent,
  TEventConsumer,
  TEventConsumerResult
} from "@app/domains/platform/events/ce/module";
import { logger } from "@app/lib/logger";

import { ScimUserDeactivatedEventV1, TScimUserDeactivatedEventData } from "./scim-ce-events";

export const SCIM_CE_USER_DEACTIVATED_CONSUMER = "ce-scim-user-deactivated";
const CONCURRENCY = 10;

type TScimCeUserDeactivatedConsumerDep = {
  tokenService: { revokeAllMySessions: (userId: string) => Promise<unknown> };
};

export const scimCeUserDeactivatedConsumerFactory = ({
  tokenService
}: TScimCeUserDeactivatedConsumerDep): TEventConsumer<TScimUserDeactivatedEventData> => {
  const $handleEvent = async (event: TEvent): Promise<TEventConsumerResult> => {
    const parsed = parseEventPayload(event, ScimUserDeactivatedEventV1.data, "scim user deactivated");
    if (parsed.failure) return parsed.failure;

    const { organizationId, userId } = parsed.data;
    try {
      await tokenService.revokeAllMySessions(userId);
      logger.info(`ce-scim: revoked sessions of a deactivated user [orgId=${organizationId}] [userId=${userId}]`);
      return { id: event.id, status: EventResultStatus.Delivered };
    } catch (error) {
      const message = error instanceof Error ? error.message : "Unknown error";
      logger.warn(`ce-scim: session revocation will retry [orgId=${organizationId}] [eventId=${event.id}]: ${message}`);
      return { id: event.id, status: EventResultStatus.Retry, error: message };
    }
  };

  return {
    name: SCIM_CE_USER_DEACTIVATED_CONSUMER,
    dataSchema: ScimUserDeactivatedEventV1.data,
    subscribesTo: (eventType) => eventType === ScimUserDeactivatedEventV1.type,
    handle: (events) =>
      runEventsConcurrentlyByKey(events, {
        keyOf: (event) => ScimUserDeactivatedEventV1.data.safeParse(event.data).data?.organizationId,
        concurrency: CONCURRENCY,
        handleEvent: $handleEvent
      })
  };
};
