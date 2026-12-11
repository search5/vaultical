import { Knex } from "knex";

import { logger } from "@app/lib/logger";

// Callers that open a request inside their own transaction have no hook that runs after it commits, so the
// notification waits on the transaction's outcome: a rolled back request never tells anyone about itself.
export const notifyAfterCommit = (tx: Knex, notify: () => Promise<void>) => {
  const settled = (tx as unknown as Partial<Knex.Transaction>).executionPromise as Promise<unknown> | undefined;
  if (settled === undefined) return notify();

  void settled
    .then(
      () => notify(),
      () => undefined
    )
    .catch((error: unknown) => logger.warn(error, "Could not notify approvers of a secret change request"));
  return Promise.resolve();
};
