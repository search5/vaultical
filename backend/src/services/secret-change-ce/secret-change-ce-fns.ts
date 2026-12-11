import { ActorType } from "@app/lib/auth/actor-types";

import { TSecretChangeCePolicy } from "./secret-change-ce-types";

export const shouldApplyCePolicy = (
  policy: Pick<TSecretChangeCePolicy, "bypassForMachineIdentities"> | null | undefined,
  actorType: ActorType
): policy is TSecretChangeCePolicy =>
  Boolean(policy) && !(policy?.bypassForMachineIdentities && actorType === ActorType.IDENTITY);

export const isBlockedByHardPolicy = (
  policy: Pick<TSecretChangeCePolicy, "bypassForMachineIdentities" | "enforcementLevel"> | null | undefined,
  actorType: ActorType
) => Boolean(policy) && shouldApplyCePolicy(policy, actorType) && policy?.enforcementLevel === "hard";
