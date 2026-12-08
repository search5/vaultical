import { Knex } from "knex";

import { TableName } from "../schemas";
import { createOnUpdateTrigger, dropOnUpdateTrigger } from "../utils";

const CE_LDAP_CONFIGS_TABLE = "ce_ldap_configs";

export async function up(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable(CE_LDAP_CONFIGS_TABLE))) {
    await knex.schema.createTable(CE_LDAP_CONFIGS_TABLE, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.uuid("orgId").notNullable().unique();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.boolean("isActive").notNullable().defaultTo(false);
      t.string("url", 1024).notNullable();
      t.string("bindDN", 1024).notNullable();
      t.binary("encryptedBindPass").notNullable();
      t.string("searchBase", 1024).notNullable();
      t.string("searchFilter", 512).notNullable().defaultTo("(uid={{username}})");
      t.string("uniqueUserAttribute", 128).notNullable().defaultTo("uid");
      t.string("emailAttribute", 128).notNullable().defaultTo("mail");
      t.string("firstNameAttribute", 128).notNullable().defaultTo("givenName");
      t.string("lastNameAttribute", 128).notNullable().defaultTo("sn");
      t.string("groupSearchBase", 1024).nullable();
      t.string("groupSearchFilter", 512).notNullable().defaultTo("(|(member={{dn}})(memberUid={{username}}))");
      t.string("groupNameAttribute", 128).notNullable().defaultTo("cn");
      t.text("caCert").nullable();
      t.boolean("tlsRejectUnauthorized").notNullable().defaultTo(true);
      t.jsonb("allowedEmailDomains").notNullable().defaultTo(JSON.stringify([]));
      t.boolean("autoProvisionUsers").notNullable().defaultTo(true);
      t.boolean("manageGroupMemberships").notNullable().defaultTo(false);
      t.timestamps(true, true, true);
    });

    await createOnUpdateTrigger(knex, CE_LDAP_CONFIGS_TABLE);
  }
}

export async function down(knex: Knex): Promise<void> {
  await knex.schema.dropTableIfExists(CE_LDAP_CONFIGS_TABLE);
  await dropOnUpdateTrigger(knex, CE_LDAP_CONFIGS_TABLE);
}
