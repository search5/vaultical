import { Knex } from "knex";

import { TableName } from "../schemas";

export async function up(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable("ce_av_session_log_storage"))) {
    await knex.schema.createTable("ce_av_session_log_storage", (t) => {
      t.uuid("id").primary().defaultTo(knex.raw("gen_random_uuid()"));
      t.string("projectId")
        .notNullable()
        .unique()
        .references("id")
        .inTable(TableName.Project)
        .onDelete("CASCADE");
      t.uuid("orgId").notNullable();
      t.string("storageBackend").notNullable().defaultTo("db");
      t.string("s3Bucket").nullable();
      t.string("s3Region").nullable();
      t.string("s3Endpoint").nullable();
      t.string("s3Prefix").notNullable().defaultTo("agent-vault-logs/");
      t.boolean("s3ForcePathStyle").notNullable().defaultTo(false);
      t.binary("encryptedS3Credentials").nullable();
      t.string("alertWebhookUrl").nullable();
      t.timestamps(true, true);
    });
  }

  if (await knex.schema.hasTable("ce_av_session_logs")) {
    if (!(await knex.schema.hasColumn("ce_av_session_logs", "storageBackend"))) {
      await knex.schema.alterTable("ce_av_session_logs", (t) => {
        t.string("storageBackend").notNullable().defaultTo("db");
        t.string("storageUri").nullable();
      });
    }
  }
}

export async function down(knex: Knex): Promise<void> {
  if (await knex.schema.hasTable("ce_av_session_logs")) {
    if (await knex.schema.hasColumn("ce_av_session_logs", "storageBackend")) {
      await knex.schema.alterTable("ce_av_session_logs", (t) => {
        t.dropColumn("storageBackend");
        t.dropColumn("storageUri");
      });
    }
  }
  await knex.schema.dropTableIfExists("ce_av_session_log_storage");
}
