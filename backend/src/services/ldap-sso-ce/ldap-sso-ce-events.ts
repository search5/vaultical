import { z } from "zod";

import { EventDefinition } from "@app/domains/platform/events/ce/module";

export const LdapGroupSyncRequestedEventV1 = EventDefinition.define({
  domain: "ldap",
  entity: "group-sync",
  action: "requested",
  version: 1,
  data: z.object({
    organizationId: z.string().uuid()
  })
});

export type TLdapGroupSyncRequestedEventData = z.infer<typeof LdapGroupSyncRequestedEventV1.data>;
