import { Knex } from "knex";

import { TableName } from "../schemas";

const FROM = "secret-change";
const TO = "ce-secret-change";

export async function up(knex: Knex): Promise<void> {
  await knex.raw(
    `UPDATE ?? AS ar
     SET status = CASE
       WHEN ar.status = 'open' THEN 'pending'
       WHEN ar.status = 'close' AND sc."hasMerged" THEN 'approved'
       WHEN ar.status = 'close' THEN 'cancelled'
       ELSE ar.status
     END
     FROM ?? AS sc
     WHERE sc."approvalRequestId" = ar.id AND ar.type = ?`,
    [TableName.ApprovalRequests, TableName.SecretChangeRequests, FROM]
  );
  await knex(TableName.ApprovalRequests).where({ type: FROM }).update({ type: TO });
  await knex(TableName.ApprovalPolicies).where({ type: FROM }).update({ type: TO });
}

export async function down(knex: Knex): Promise<void> {
  await knex(TableName.ApprovalPolicies).where({ type: TO }).update({ type: FROM });
  await knex(TableName.ApprovalRequests).where({ type: TO }).update({ type: FROM });
}
