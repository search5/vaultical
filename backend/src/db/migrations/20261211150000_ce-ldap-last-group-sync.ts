import { Knex } from "knex";

export async function up(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable("ce_ldap_configs"))) return;
  if (await knex.schema.hasColumn("ce_ldap_configs", "lastGroupSyncAt")) return;
  await knex.schema.alterTable("ce_ldap_configs", (t) => {
    t.timestamp("lastGroupSyncAt", { useTz: true }).nullable();
  });
}

export async function down(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable("ce_ldap_configs"))) return;
  if (!(await knex.schema.hasColumn("ce_ldap_configs", "lastGroupSyncAt"))) return;
  await knex.schema.alterTable("ce_ldap_configs", (t) => {
    t.dropColumn("lastGroupSyncAt");
  });
}
