import { Knex } from "knex";

const TABLE = "ce_ldap_configs";

export async function up(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable(TABLE))) return;
  const hasStatus = await knex.schema.hasColumn(TABLE, "healthStatus");
  if (hasStatus) return;
  await knex.schema.alterTable(TABLE, (t) => {
    t.string("healthStatus", 16).nullable();
    t.timestamp("healthCheckedAt", { useTz: true }).nullable();
    t.string("healthError", 512).nullable();
  });
}

export async function down(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable(TABLE))) return;
  if (!(await knex.schema.hasColumn(TABLE, "healthStatus"))) return;
  await knex.schema.alterTable(TABLE, (t) => {
    t.dropColumn("healthStatus");
    t.dropColumn("healthCheckedAt");
    t.dropColumn("healthError");
  });
}
