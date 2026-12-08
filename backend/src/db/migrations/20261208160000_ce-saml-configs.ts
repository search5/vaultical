import { Knex } from "knex";

import { TableName } from "../schemas";
import { createOnUpdateTrigger, dropOnUpdateTrigger } from "../utils";

const CE_SAML_CONFIGS_TABLE = "ce_saml_configs";

export async function up(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable(CE_SAML_CONFIGS_TABLE))) {
    await knex.schema.createTable(CE_SAML_CONFIGS_TABLE, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.uuid("orgId").notNullable().unique();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.boolean("isActive").notNullable().defaultTo(false);
      t.string("displayName", 64).notNullable().defaultTo("SAML SSO");
      t.string("entryPoint", 512).notNullable();
      t.string("issuer", 512).notNullable();
      t.string("idpIssuer", 512).nullable();
      t.binary("encryptedIdpCert").notNullable();
      t.string("certFingerprint", 128).nullable();
      t.timestamp("certNotAfter").nullable();
      t.string("emailAttribute", 128).notNullable().defaultTo("email");
      t.string("firstNameAttribute", 128).notNullable().defaultTo("firstName");
      t.string("lastNameAttribute", 128).notNullable().defaultTo("lastName");
      t.string("groupsAttribute", 128).notNullable().defaultTo("groups");
      t.text("allowedEmailDomains").nullable();
      t.boolean("manageGroupMemberships").notNullable().defaultTo(false);
      t.boolean("allowIdpInitiated").notNullable().defaultTo(false);
      t.boolean("wantAssertionsSigned").notNullable().defaultTo(true);
      t.timestamps(true, true, true);
    });

    await createOnUpdateTrigger(knex, CE_SAML_CONFIGS_TABLE);
  }
}

export async function down(knex: Knex): Promise<void> {
  await knex.schema.dropTableIfExists(CE_SAML_CONFIGS_TABLE);
  await dropOnUpdateTrigger(knex, CE_SAML_CONFIGS_TABLE);
}
