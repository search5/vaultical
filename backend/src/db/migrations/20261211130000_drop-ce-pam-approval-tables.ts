import { Knex } from "knex";

import { TableName } from "../schemas";

export async function up(knex: Knex): Promise<void> {
  if (await knex.schema.hasTable("ce_pam_sessions")) {
    await knex.schema.alterTable("ce_pam_sessions", (t) => {
      t.dropForeign(["accessRequestId"]);
    });
    await knex.raw(`UPDATE ce_pam_sessions SET "accessRequestId" = NULL`);
    await knex.schema.alterTable("ce_pam_sessions", (t) => {
      t.foreign("accessRequestId").references("id").inTable(TableName.ApprovalRequests).onDelete("SET NULL");
    });
  }

  await knex.schema.dropTableIfExists("ce_pam_access_request_reviews");
  await knex.schema.dropTableIfExists("ce_pam_access_requests");
  await knex.schema.dropTableIfExists("ce_pam_approval_policies");
}

export async function down(): Promise<void> {
  // The dropped requests and policies moved to the shared approval module; there is nothing to restore.
}
