import { Knex } from "knex";

import { TableName } from "../schemas";
import { createOnUpdateTrigger, dropOnUpdateTrigger } from "../utils";

const CE_SCIM_TOKENS_TABLE = "ce_scim_tokens";
const CE_SCIM_EXTERNAL_IDS_TABLE = "ce_scim_external_ids";
const CE_SCIM_EVENTS_TABLE = "ce_scim_events";

export async function up(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable(CE_SCIM_TOKENS_TABLE))) {
    await knex.schema.createTable(CE_SCIM_TOKENS_TABLE, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.uuid("orgId").notNullable();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.string("description", 255).notNullable().defaultTo("");
      t.string("tokenPrefix", 32).notNullable();
      t.string("tokenHash", 128).notNullable().unique();
      t.integer("ttlDays").nullable();
      t.timestamp("expiresAt").nullable();
      t.timestamp("lastUsedAt").nullable();
      t.uuid("createdByUserId").nullable();
      t.foreign("createdByUserId").references("id").inTable(TableName.Users).onDelete("SET NULL");
      t.timestamps(true, true, true);
      t.index(["orgId"]);
    });
    await createOnUpdateTrigger(knex, CE_SCIM_TOKENS_TABLE);
  }

  if (!(await knex.schema.hasTable(CE_SCIM_EXTERNAL_IDS_TABLE))) {
    await knex.schema.createTable(CE_SCIM_EXTERNAL_IDS_TABLE, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.uuid("orgId").notNullable();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.string("resourceType", 16).notNullable();
      t.uuid("resourceId").notNullable();
      t.string("externalId", 512).notNullable();
      t.timestamps(true, true, true);
      t.unique(["orgId", "resourceType", "resourceId"]);
      t.index(["orgId", "resourceType", "externalId"]);
    });
    await createOnUpdateTrigger(knex, CE_SCIM_EXTERNAL_IDS_TABLE);
  }

  if (!(await knex.schema.hasTable(CE_SCIM_EVENTS_TABLE))) {
    await knex.schema.createTable(CE_SCIM_EVENTS_TABLE, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.uuid("orgId").notNullable();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.uuid("tokenId").nullable();
      t.foreign("tokenId").references("id").inTable(CE_SCIM_TOKENS_TABLE).onDelete("SET NULL");
      t.string("method", 16).notNullable();
      t.string("path", 512).notNullable();
      t.string("resourceType", 16).notNullable();
      t.string("resourceId", 128).nullable();
      t.integer("statusCode").notNullable();
      t.string("summary", 512).notNullable();
      t.timestamp("createdAt").notNullable().defaultTo(knex.fn.now());
      t.index(["orgId", "createdAt"]);
    });
  }
}

export async function down(knex: Knex): Promise<void> {
  await knex.schema.dropTableIfExists(CE_SCIM_EVENTS_TABLE);
  await knex.schema.dropTableIfExists(CE_SCIM_EXTERNAL_IDS_TABLE);
  await dropOnUpdateTrigger(knex, CE_SCIM_EXTERNAL_IDS_TABLE);
  await knex.schema.dropTableIfExists(CE_SCIM_TOKENS_TABLE);
  await dropOnUpdateTrigger(knex, CE_SCIM_TOKENS_TABLE);
}
