import { Knex } from "knex";

import { TableName } from "../schemas";

const CE_PAM_SESSION_ACTIVITIES = "ce_pam_session_activities";
const CE_PAM_SESSION_RECORDINGS = "ce_pam_session_recordings";

export async function up(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable(CE_PAM_SESSION_ACTIVITIES))) {
    await knex.schema.createTable(CE_PAM_SESSION_ACTIVITIES, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.uuid("sessionId").notNullable();
      t.foreign("sessionId").references("id").inTable("ce_pam_sessions").onDelete("CASCADE");
      t.uuid("orgId").notNullable();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.string("eventType", 64).notNullable();
      t.text("payload").notNullable();
      t.integer("durationMs").nullable();
      t.boolean("blocked").notNullable().defaultTo(false);
      t.timestamp("occurredAt").notNullable().defaultTo(knex.fn.now());
      t.index(["sessionId", "occurredAt"]);
      t.index(["orgId", "occurredAt"]);
    });
  }

  if (!(await knex.schema.hasTable(CE_PAM_SESSION_RECORDINGS))) {
    await knex.schema.createTable(CE_PAM_SESSION_RECORDINGS, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.uuid("sessionId").notNullable();
      t.foreign("sessionId").references("id").inTable("ce_pam_sessions").onDelete("CASCADE");
      t.uuid("orgId").notNullable();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.string("format", 32).notNullable().defaultTo("asciicast-v2");
      t.string("storageBackend", 16).notNullable().defaultTo("db");
      t.binary("encryptedBlob").nullable();
      t.string("storageUri", 1024).nullable();
      t.integer("sizeBytes").notNullable().defaultTo(0);
      t.integer("durationMs").notNullable().defaultTo(0);
      t.timestamp("createdAt").notNullable().defaultTo(knex.fn.now());
      t.index(["sessionId"]);
      t.index(["orgId"]);
    });
  }
}

export async function down(knex: Knex): Promise<void> {
  await knex.schema.dropTableIfExists(CE_PAM_SESSION_RECORDINGS);
  await knex.schema.dropTableIfExists(CE_PAM_SESSION_ACTIVITIES);
}
