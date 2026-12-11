import { z } from "zod";

import { EventDefinition } from "@app/domains/platform/events/ce/module";

export const SecretVersionRetentionPolicyChangedEventV1 = EventDefinition.define({
  domain: "ce",
  entity: "secret-version-retention",
  action: "policy-changed",
  version: 1,
  data: z.object({
    projectId: z.string().min(1)
  })
});

export type TSecretVersionRetentionPolicyChangedEventData = z.infer<
  typeof SecretVersionRetentionPolicyChangedEventV1.data
>;
