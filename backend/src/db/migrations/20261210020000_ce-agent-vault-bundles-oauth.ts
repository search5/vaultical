import { Knex } from "knex";

import { TableName } from "../schemas";
import { createOnUpdateTrigger, dropOnUpdateTrigger } from "../utils";

const CE_AV_ACCESS_BUNDLES = "ce_av_access_bundles";
const CE_AV_DELEGATIONS = "ce_av_delegations";
const CE_AV_OAUTH_CONNECTIONS = "ce_av_oauth_connections";
const CE_AV_OAUTH_USER_TOKENS = "ce_av_oauth_user_tokens";
const CE_AV_VARIABLES = "ce_av_variables";
const CE_AV_PROXY_CAS = "ce_av_proxy_cas";

export async function up(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable(CE_AV_ACCESS_BUNDLES))) {
    await knex.schema.createTable(CE_AV_ACCESS_BUNDLES, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.string("projectId").notNullable();
      t.foreign("projectId").references("id").inTable(TableName.Project).onDelete("CASCADE");
      t.string("name", 128).notNullable();
      t.string("description", 512).nullable();
      t.jsonb("rules").notNullable().defaultTo(JSON.stringify([]));
      t.timestamps(true, true, true);
      t.index(["projectId"]);
    });
    await createOnUpdateTrigger(knex, CE_AV_ACCESS_BUNDLES);
  }

  if (!(await knex.schema.hasTable(CE_AV_DELEGATIONS))) {
    await knex.schema.createTable(CE_AV_DELEGATIONS, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.string("projectId").notNullable();
      t.foreign("projectId").references("id").inTable(TableName.Project).onDelete("CASCADE");
      t.uuid("delegatorUserId").notNullable();
      t.foreign("delegatorUserId").references("id").inTable(TableName.Users).onDelete("CASCADE");
      t.string("delegateeName", 128).notNullable();
      t.uuid("bundleId").nullable();
      t.foreign("bundleId").references("id").inTable(CE_AV_ACCESS_BUNDLES).onDelete("SET NULL");
      t.integer("maxCalls").nullable();
      t.integer("usedCalls").notNullable().defaultTo(0);
      t.timestamp("expiresAt").notNullable();
      t.timestamp("revokedAt").nullable();
      t.timestamps(true, true, true);
      t.index(["projectId"]);
    });
    await createOnUpdateTrigger(knex, CE_AV_DELEGATIONS);
  }

  if (!(await knex.schema.hasTable(CE_AV_OAUTH_CONNECTIONS))) {
    await knex.schema.createTable(CE_AV_OAUTH_CONNECTIONS, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.string("projectId").notNullable();
      t.foreign("projectId").references("id").inTable(TableName.Project).onDelete("CASCADE");
      t.uuid("orgId").notNullable();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.string("name", 128).notNullable();
      t.string("provider", 64).notNullable();
      t.string("clientId", 256).notNullable();
      t.binary("encryptedClientSecret").notNullable();
      t.string("authorizeUrl", 512).notNullable();
      t.string("tokenUrl", 512).notNullable();
      t.string("scopes", 512).notNullable().defaultTo("");
      t.uuid("credentialId").nullable();
      t.timestamps(true, true, true);
      t.index(["projectId"]);
    });
    await createOnUpdateTrigger(knex, CE_AV_OAUTH_CONNECTIONS);
  }

  if (!(await knex.schema.hasTable(CE_AV_OAUTH_USER_TOKENS))) {
    await knex.schema.createTable(CE_AV_OAUTH_USER_TOKENS, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.uuid("connectionId").notNullable();
      t.foreign("connectionId")
        .references("id")
        .inTable(CE_AV_OAUTH_CONNECTIONS)
        .onDelete("CASCADE");
      t.uuid("userId").notNullable();
      t.foreign("userId").references("id").inTable(TableName.Users).onDelete("CASCADE");
      t.binary("encryptedTokens").notNullable();
      t.timestamp("expiresAt").nullable();
      t.timestamps(true, true, true);
      t.unique(["connectionId", "userId"]);
    });
    await createOnUpdateTrigger(knex, CE_AV_OAUTH_USER_TOKENS);
  }

  if (!(await knex.schema.hasTable(CE_AV_VARIABLES))) {
    await knex.schema.createTable(CE_AV_VARIABLES, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.string("projectId").notNullable();
      t.foreign("projectId").references("id").inTable(TableName.Project).onDelete("CASCADE");
      t.string("key", 128).notNullable();
      t.text("value").notNullable();
      t.string("description", 512).nullable();
      t.timestamps(true, true, true);
      t.unique(["projectId", "key"]);
    });
    await createOnUpdateTrigger(knex, CE_AV_VARIABLES);
  }

  if (!(await knex.schema.hasTable(CE_AV_PROXY_CAS))) {
    await knex.schema.createTable(CE_AV_PROXY_CAS, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.string("projectId").notNullable();
      t.foreign("projectId").references("id").inTable(TableName.Project).onDelete("CASCADE");
      t.uuid("orgId").notNullable();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.string("commonName", 256).notNullable();
      t.text("certificatePem").notNullable();
      t.binary("encryptedPrivateKey").notNullable();
      t.timestamp("expiresAt").notNullable();
      t.timestamps(true, true, true);
      t.index(["projectId"]);
    });
    await createOnUpdateTrigger(knex, CE_AV_PROXY_CAS);
  }
}

export async function down(knex: Knex): Promise<void> {
  await dropOnUpdateTrigger(knex, CE_AV_PROXY_CAS);
  await knex.schema.dropTableIfExists(CE_AV_PROXY_CAS);
  await dropOnUpdateTrigger(knex, CE_AV_VARIABLES);
  await knex.schema.dropTableIfExists(CE_AV_VARIABLES);
  await dropOnUpdateTrigger(knex, CE_AV_OAUTH_USER_TOKENS);
  await knex.schema.dropTableIfExists(CE_AV_OAUTH_USER_TOKENS);
  await dropOnUpdateTrigger(knex, CE_AV_OAUTH_CONNECTIONS);
  await knex.schema.dropTableIfExists(CE_AV_OAUTH_CONNECTIONS);
  await dropOnUpdateTrigger(knex, CE_AV_DELEGATIONS);
  await knex.schema.dropTableIfExists(CE_AV_DELEGATIONS);
  await dropOnUpdateTrigger(knex, CE_AV_ACCESS_BUNDLES);
  await knex.schema.dropTableIfExists(CE_AV_ACCESS_BUNDLES);
}
