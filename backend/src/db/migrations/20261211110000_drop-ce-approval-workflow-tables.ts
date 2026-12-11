import { Knex } from "knex";

export async function up(knex: Knex): Promise<void> {
  await knex.schema.dropTableIfExists("ce_access_grants");
  await knex.schema.dropTableIfExists("ce_approval_reviews");
  await knex.schema.dropTableIfExists("ce_approval_requests");
  await knex.schema.dropTableIfExists("ce_approval_policies");
}

export async function down(): Promise<void> {
  // The dropped workflow data moved to the shared approval module; there is nothing to restore.
}
