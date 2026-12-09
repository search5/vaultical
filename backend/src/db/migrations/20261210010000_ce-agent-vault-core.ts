import { Knex } from "knex";

import { TableName } from "../schemas";
import { createOnUpdateTrigger, dropOnUpdateTrigger } from "../utils";

const CE_AV_CREDENTIALS = "ce_av_credentials";
const CE_AV_PERSONAL_VALUES = "ce_av_personal_values";
const CE_AV_SESSIONS = "ce_av_sessions";

export async function up(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable(CE_AV_CREDENTIALS))) {
    await knex.schema.createTable(CE_AV_CREDENTIALS, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.string("projectId").notNullable();
      t.foreign("projectId").references("id").inTable(TableName.Project).onDelete("CASCADE");
      t.uuid("orgId").notNullable();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.string("name", 128).notNullable();
      t.string("slug", 128).notNullable();
      t.string("authType", 32).notNullable();
      t.binary("encryptedPayload").notNullable();
      t.string("baseUrl", 512).nullable();
      t.jsonb("allowedHosts").notNullable().defaultTo(JSON.stringify([]));
      t.jsonb("allowedMethods").notNullable().defaultTo(JSON.stringify(["GET", "POST"]));
      t.jsonb("allowedPathPatterns").notNullable().defaultTo(JSON.stringify(["/*"]));
      t.boolean("allowPrivateNetwork").notNullable().defaultTo(false);
      t.timestamps(true, true, true);
      t.unique(["projectId", "slug"]);
      t.index(["projectId"]);
      t.index(["orgId"]);
    });
    await createOnUpdateTrigger(knex, CE_AV_CREDENTIALS);
  }

  if (!(await knex.schema.hasTable(CE_AV_PERSONAL_VALUES))) {
    await knex.schema.createTable(CE_AV_PERSONAL_VALUES, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.uuid("credentialId").notNullable();
      t.foreign("credentialId").references("id").inTable(CE_AV_CREDENTIALS).onDelete("CASCADE");
      t.uuid("userId").notNullable();
      t.foreign("userId").references("id").inTable(TableName.Users).onDelete("CASCADE");
      t.binary("encryptedPayload").notNullable();
      t.timestamps(true, true, true);
      t.unique(["credentialId", "userId"]);
    });
    await createOnUpdateTrigger(knex, CE_AV_PERSONAL_VALUES);
  }

  if (!(await knex.schema.hasTable(CE_AV_SESSIONS))) {
    await knex.schema.createTable(CE_AV_SESSIONS, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.string("projectId").notNullable();
      t.foreign("projectId").references("id").inTable(TableName.Project).onDelete("CASCADE");
      t.uuid("orgId").notNullable();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.string("name", 128).notNullable().defaultTo("Agent Session");
      t.string("actorType", 32).notNullable().defaultTo("user");
      t.uuid("actorId").notNullable();
      t.string("tokenPrefix", 32).notNullable();
      t.string("tokenHash", 128).notNullable().unique();
      t.jsonb("bundleIds").notNullable().defaultTo(JSON.stringify([]));
      t.uuid("delegationId").nullable();
      t.timestamp("expiresAt").notNullable();
      t.timestamp("revokedAt").nullable();
      t.timestamp("lastUsedAt").nullable();
      t.timestamps(true, true, true);
      t.index(["projectId"]);
      t.index(["tokenHash"]);
    });
    await createOnUpdateTrigger(knex, CE_AV_SESSIONS);
  }
}

export async function down(knex: Knex): Promise<void> {
  await dropOnUpdateTrigger(knex, CE_AV_SESSIONS);
  await knex.schema.dropTableIfExists(CE_AV_SESSIONS);
  await dropOnUpdateTrigger(knex, CE_AV_PERSONAL_VALUES);
  await knex.schema.dropTableIfExists(CE_AV_PERSONAL_VALUES);
  await dropOnUpdateTrigger(knex, CE_AV_CREDENTIALS);
  await knex.schema.dropTableIfExists(CE_AV_CREDENTIALS);
}
