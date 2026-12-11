import {
  EventResultStatus,
  parseEventPayload,
  runEventsConcurrentlyByKey,
  TEvent,
  TEventConsumer,
  TEventConsumerResult
} from "@app/domains/platform/events/ce/module";
import { logger } from "@app/lib/logger";

import {
  SecretVersionRetentionPolicyChangedEventV1,
  TSecretVersionRetentionPolicyChangedEventData
} from "./secret-version-ce-events";

export const SECRET_VERSION_CE_RETENTION_CONSUMER = "ce-secret-version-retention-policy";
const CONCURRENCY = 5;

export const secretVersionRetentionConsumerFactory = ({
  pruneProjectVersions
}: {
  pruneProjectVersions: (input: { projectId: string }) => Promise<unknown>;
}): TEventConsumer<TSecretVersionRetentionPolicyChangedEventData> => {
  const $handleEvent = async (event: TEvent): Promise<TEventConsumerResult> => {
    const parsed = parseEventPayload(
      event,
      SecretVersionRetentionPolicyChangedEventV1.data,
      "secret version retention policy changed"
    );
    if (parsed.failure) return parsed.failure;

    try {
      await pruneProjectVersions({ projectId: parsed.data.projectId });
      return { id: event.id, status: EventResultStatus.Delivered };
    } catch (error) {
      const message = error instanceof Error ? error.message : "Unknown error";
      logger.warn(
        `ce-secret-version: retention prune will retry [projectId=${parsed.data.projectId}] [eventId=${event.id}]: ${message}`
      );
      return { id: event.id, status: EventResultStatus.Retry, error: message };
    }
  };

  return {
    name: SECRET_VERSION_CE_RETENTION_CONSUMER,
    dataSchema: SecretVersionRetentionPolicyChangedEventV1.data,
    subscribesTo: (eventType) => eventType === SecretVersionRetentionPolicyChangedEventV1.type,
    handle: (events) =>
      runEventsConcurrentlyByKey(events, {
        keyOf: (event) => SecretVersionRetentionPolicyChangedEventV1.data.safeParse(event.data).data?.projectId,
        concurrency: CONCURRENCY,
        handleEvent: $handleEvent
      })
  };
};
