import { Knex } from "knex";

import { TableName } from "../schemas";
import { createOnUpdateTrigger, dropOnUpdateTrigger } from "../utils";

const CE_AV_QUOTAS = "ce_av_quotas";
const CE_AV_USAGE_RECORDS = "ce_av_usage_records";

export async function up(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable(CE_AV_QUOTAS))) {
    await knex.schema.createTable(CE_AV_QUOTAS, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.string("projectId").notNullable();
      t.foreign("projectId").references("id").inTable(TableName.Project).onDelete("CASCADE");
      t.string("scopeType", 32).notNullable().defaultTo("project");
      t.string("scopeId", 128).notNullable();
      t.integer("rpmLimit").nullable();
      t.integer("dailyRequestLimit").nullable();
      t.bigInteger("monthlyTokenLimit").nullable();
      t.integer("monthlyCostCentsLimit").nullable();
      t.timestamps(true, true, true);
      t.unique(["projectId", "scopeType", "scopeId"]);
    });
    await createOnUpdateTrigger(knex, CE_AV_QUOTAS);
  }

  if (!(await knex.schema.hasTable(CE_AV_USAGE_RECORDS))) {
    await knex.schema.createTable(CE_AV_USAGE_RECORDS, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.string("projectId").notNullable();
      t.foreign("projectId").references("id").inTable(TableName.Project).onDelete("CASCADE");
      t.uuid("orgId").notNullable();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.uuid("sessionId").nullable();
      t.uuid("credentialId").nullable();
      t.string("provider", 64).notNullable().defaultTo("http");
      t.string("model", 128).nullable();
      t.integer("promptTokens").notNullable().defaultTo(0);
      t.integer("completionTokens").notNullable().defaultTo(0);
      t.integer("totalTokens").notNullable().defaultTo(0);
      t.bigInteger("estimatedCostMicroUsd").notNullable().defaultTo(0);
      t.timestamp("createdAt").notNullable().defaultTo(knex.fn.now());
      t.index(["projectId", "createdAt"]);
    });
  }
}

export async function down(knex: Knex): Promise<void> {
  await knex.schema.dropTableIfExists(CE_AV_USAGE_RECORDS);
  await dropOnUpdateTrigger(knex, CE_AV_QUOTAS);
  await knex.schema.dropTableIfExists(CE_AV_QUOTAS);
}
