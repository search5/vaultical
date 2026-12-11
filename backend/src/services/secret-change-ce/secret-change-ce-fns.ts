import { ActorType } from "@app/lib/auth/actor-types";

import { TSecretChangeCePolicy } from "./secret-change-ce-types";

export const shouldApplyCePolicy = (
  policy: Pick<TSecretChangeCePolicy, "bypassForMachineIdentities"> | null | undefined,
  actorType: ActorType
): policy is TSecretChangeCePolicy =>
  Boolean(policy) && !(policy?.bypassForMachineIdentities && actorType === ActorType.IDENTITY);
