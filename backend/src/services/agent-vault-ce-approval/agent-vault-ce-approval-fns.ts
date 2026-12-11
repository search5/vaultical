import crypto from "node:crypto";

import { TAvCeApprovalConditions } from "./agent-vault-ce-approval-types";

export const computeRequestFingerprint = ({
  sessionId,
  credentialId,
  method,
  url,
  body
}: {
  sessionId: string;
  credentialId: string;
  method: string;
  url: string;
  body: string;
}) =>
  crypto
    .createHash("sha256")
    .update(JSON.stringify([sessionId, credentialId, method.toUpperCase(), url, body]))
    .digest("hex");

export const findPolicyForHook = <P extends { conditions?: unknown }>(policies: P[], hookId: string): P | null =>
  policies.find(
    (policy) =>
      (policy.conditions as { conditions?: Partial<TAvCeApprovalConditions> } | null | undefined)?.conditions
        ?.hookId === hookId
  ) ?? null;
