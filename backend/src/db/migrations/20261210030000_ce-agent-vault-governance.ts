import { Knex } from "knex";

import { TableName } from "../schemas";
import { createOnUpdateTrigger, dropOnUpdateTrigger } from "../utils";

const CE_AV_SKILLS = "ce_av_skills";
const CE_AV_HOOKS = "ce_av_hooks";
const CE_AV_SESSION_LOGS = "ce_av_session_logs";

export async function up(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable(CE_AV_SKILLS))) {
    await knex.schema.createTable(CE_AV_SKILLS, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.string("projectId").notNullable();
      t.foreign("projectId").references("id").inTable(TableName.Project).onDelete("CASCADE");
      t.string("name", 128).notNullable();
      t.uuid("credentialId").nullable();
      t.foreign("credentialId").references("id").inTable("ce_av_credentials").onDelete("SET NULL");
      t.string("method", 16).notNullable().defaultTo("GET");
      t.string("pathTemplate", 512).notNullable().defaultTo("/");
      t.jsonb("inputSchema").notNullable().defaultTo(JSON.stringify({}));
      t.string("riskLevel", 16).notNullable().defaultTo("low");
      t.boolean("requireApproval").notNullable().defaultTo(false);
      t.timestamps(true, true, true);
      t.index(["projectId"]);
    });
    await createOnUpdateTrigger(knex, CE_AV_SKILLS);
  }

  if (!(await knex.schema.hasTable(CE_AV_HOOKS))) {
    await knex.schema.createTable(CE_AV_HOOKS, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.string("projectId").notNullable();
      t.foreign("projectId").references("id").inTable(TableName.Project).onDelete("CASCADE");
      t.string("name", 128).notNullable();
      t.string("stage", 16).notNullable();
      t.string("hookType", 32).notNullable();
      t.jsonb("config").notNullable().defaultTo(JSON.stringify({}));
      t.boolean("isActive").notNullable().defaultTo(true);
      t.integer("priority").notNullable().defaultTo(100);
      t.timestamps(true, true, true);
      t.index(["projectId", "stage"]);
    });
    await createOnUpdateTrigger(knex, CE_AV_HOOKS);
  }

  if (!(await knex.schema.hasTable(CE_AV_SESSION_LOGS))) {
    await knex.schema.createTable(CE_AV_SESSION_LOGS, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.uuid("sessionId").notNullable();
      t.foreign("sessionId").references("id").inTable("ce_av_sessions").onDelete("CASCADE");
      t.string("projectId").notNullable();
      t.foreign("projectId").references("id").inTable(TableName.Project).onDelete("CASCADE");
      t.uuid("orgId").notNullable();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.uuid("credentialId").nullable();
      t.string("method", 16).notNullable();
      t.string("targetUrl", 1024).notNullable();
      t.integer("statusCode").nullable();
      t.integer("latencyMs").notNullable().defaultTo(0);
      t.string("decision", 32).notNullable().defaultTo("allowed");
      t.text("hookNotes").nullable();
      t.timestamp("createdAt").notNullable().defaultTo(knex.fn.now());
      t.index(["projectId", "createdAt"]);
      t.index(["sessionId"]);
    });
  }
}

export async function down(knex: Knex): Promise<void> {
  await knex.schema.dropTableIfExists(CE_AV_SESSION_LOGS);
  await dropOnUpdateTrigger(knex, CE_AV_HOOKS);
  await knex.schema.dropTableIfExists(CE_AV_HOOKS);
  await dropOnUpdateTrigger(knex, CE_AV_SKILLS);
  await knex.schema.dropTableIfExists(CE_AV_SKILLS);
}
