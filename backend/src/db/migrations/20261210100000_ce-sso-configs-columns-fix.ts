import { Knex } from "knex";

export async function up(knex: Knex): Promise<void> {
  if (await knex.schema.hasTable("ce_oauth2_configs")) {
    if (!(await knex.schema.hasColumn("ce_oauth2_configs", "enforceSso"))) {
      await knex.schema.alterTable("ce_oauth2_configs", (t) => {
        t.boolean("enforceSso").notNullable().defaultTo(false);
        t.boolean("autoProvisionUsers").notNullable().defaultTo(true);
        t.boolean("pruneRemovedGroupMemberships").notNullable().defaultTo(true);
      });
    }
  }

  if (await knex.schema.hasTable("ce_saml_configs")) {
    if (!(await knex.schema.hasColumn("ce_saml_configs", "enforceSso"))) {
      await knex.schema.alterTable("ce_saml_configs", (t) => {
        t.boolean("enforceSso").notNullable().defaultTo(false);
        t.boolean("autoProvisionUsers").notNullable().defaultTo(true);
        t.boolean("pruneRemovedGroupMemberships").notNullable().defaultTo(true);
      });
    }
  }
}

export async function down(knex: Knex): Promise<void> {
  if (await knex.schema.hasTable("ce_saml_configs")) {
    if (await knex.schema.hasColumn("ce_saml_configs", "enforceSso")) {
      await knex.schema.alterTable("ce_saml_configs", (t) => {
        t.dropColumn("enforceSso");
        t.dropColumn("autoProvisionUsers");
        t.dropColumn("pruneRemovedGroupMemberships");
      });
    }
  }

  if (await knex.schema.hasTable("ce_oauth2_configs")) {
    if (await knex.schema.hasColumn("ce_oauth2_configs", "enforceSso")) {
      await knex.schema.alterTable("ce_oauth2_configs", (t) => {
        t.dropColumn("enforceSso");
        t.dropColumn("autoProvisionUsers");
        t.dropColumn("pruneRemovedGroupMemberships");
      });
    }
  }
}
