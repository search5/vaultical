import { Knex } from "knex";

import { TableName } from "../schemas";
import { createOnUpdateTrigger, dropOnUpdateTrigger } from "../utils";

const CE_OAUTH2_CONFIGS_TABLE = "ce_oauth2_configs";

export async function up(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable(CE_OAUTH2_CONFIGS_TABLE))) {
    await knex.schema.createTable(CE_OAUTH2_CONFIGS_TABLE, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.uuid("orgId").notNullable().unique();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.string("protocolMode", 16).notNullable().defaultTo("oidc");
      t.string("configurationType", 16).notNullable().defaultTo("discovery");
      t.boolean("isActive").notNullable().defaultTo(false);
      t.string("displayName", 64).notNullable().defaultTo("SSO");
      t.string("discoveryUrl", 512).nullable();
      t.string("issuer", 512).nullable();
      t.string("authorizationEndpoint", 512).nullable();
      t.string("tokenEndpoint", 512).nullable();
      t.string("userinfoEndpoint", 512).nullable();
      t.string("jwksUri", 512).nullable();
      t.string("clientId", 256).notNullable();
      t.binary("encryptedClientSecret").nullable();
      t.string("scopes", 512).notNullable().defaultTo("openid email profile");
      t.string("emailClaim", 64).notNullable().defaultTo("email");
      t.string("nameClaim", 64).notNullable().defaultTo("name");
      t.string("groupsClaim", 64).notNullable().defaultTo("groups");
      t.text("allowedEmailDomains").nullable();
      t.boolean("manageGroupMemberships").notNullable().defaultTo(false);
      t.boolean("usePkce").notNullable().defaultTo(true);
      t.timestamps(true, true, true);
    });

    await createOnUpdateTrigger(knex, CE_OAUTH2_CONFIGS_TABLE);
  }
}

export async function down(knex: Knex): Promise<void> {
  await knex.schema.dropTableIfExists(CE_OAUTH2_CONFIGS_TABLE);
  await dropOnUpdateTrigger(knex, CE_OAUTH2_CONFIGS_TABLE);
}
