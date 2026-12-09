import { Knex } from "knex";

export async function up(knex: Knex): Promise<void> {
  if (await knex.schema.hasTable("ce_oauth2_sso_configs")) {
    if (!(await knex.schema.hasColumn("ce_oauth2_sso_configs", "enforceSso"))) {
      await knex.schema.alterTable("ce_oauth2_sso_configs", (t) => {
        t.boolean("enforceSso").notNullable().defaultTo(false);
        t.boolean("autoProvisionUsers").notNullable().defaultTo(true);
        t.boolean("pruneRemovedGroupMemberships").notNullable().defaultTo(true);
      });
    }
  }

  if (await knex.schema.hasTable("ce_saml_sso_configs")) {
    if (!(await knex.schema.hasColumn("ce_saml_sso_configs", "enforceSso"))) {
      await knex.schema.alterTable("ce_saml_sso_configs", (t) => {
        t.boolean("enforceSso").notNullable().defaultTo(false);
        t.boolean("autoProvisionUsers").notNullable().defaultTo(true);
        t.boolean("pruneRemovedGroupMemberships").notNullable().defaultTo(true);
      });
    }
  }

  if (await knex.schema.hasTable("ce_ldap_configs")) {
    if (!(await knex.schema.hasColumn("ce_ldap_configs", "useStartTls"))) {
      await knex.schema.alterTable("ce_ldap_configs", (t) => {
        t.boolean("useStartTls").notNullable().defaultTo(false);
        t.boolean("enforceSso").notNullable().defaultTo(false);
        t.boolean("resolveNestedGroups").notNullable().defaultTo(false);
        t.boolean("pruneRemovedGroupMemberships").notNullable().defaultTo(true);
        t.boolean("periodicSyncEnabled").notNullable().defaultTo(false);
        t.integer("syncIntervalMinutes").notNullable().defaultTo(60);
      });
    }
  }
}

export async function down(knex: Knex): Promise<void> {
  if (await knex.schema.hasTable("ce_ldap_configs")) {
    if (await knex.schema.hasColumn("ce_ldap_configs", "useStartTls")) {
      await knex.schema.alterTable("ce_ldap_configs", (t) => {
        t.dropColumn("useStartTls");
        t.dropColumn("enforceSso");
        t.dropColumn("resolveNestedGroups");
        t.dropColumn("pruneRemovedGroupMemberships");
        t.dropColumn("periodicSyncEnabled");
        t.dropColumn("syncIntervalMinutes");
      });
    }
  }
  if (await knex.schema.hasTable("ce_saml_sso_configs")) {
    if (await knex.schema.hasColumn("ce_saml_sso_configs", "enforceSso")) {
      await knex.schema.alterTable("ce_saml_sso_configs", (t) => {
        t.dropColumn("enforceSso");
        t.dropColumn("autoProvisionUsers");
        t.dropColumn("pruneRemovedGroupMemberships");
      });
    }
  }
  if (await knex.schema.hasTable("ce_oauth2_sso_configs")) {
    if (await knex.schema.hasColumn("ce_oauth2_sso_configs", "enforceSso")) {
      await knex.schema.alterTable("ce_oauth2_sso_configs", (t) => {
        t.dropColumn("enforceSso");
        t.dropColumn("autoProvisionUsers");
        t.dropColumn("pruneRemovedGroupMemberships");
      });
    }
  }
}
