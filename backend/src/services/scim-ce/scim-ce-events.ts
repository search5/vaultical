import { z } from "zod";

import { EventDefinition } from "@app/domains/platform/events/ce/module";

export const ScimUserDeactivatedEventV1 = EventDefinition.define({
  domain: "scim",
  entity: "user",
  action: "deactivated",
  version: 1,
  data: z.object({
    organizationId: z.string().uuid(),
    userId: z.string().uuid()
  })
});

export type TScimUserDeactivatedEventData = z.infer<typeof ScimUserDeactivatedEventV1.data>;
