import { Knex } from "knex";

const CREDENTIALS = "ce_av_credentials";
const SESSION_LOGS = "ce_av_session_logs";

export async function up(knex: Knex): Promise<void> {
  if (await knex.schema.hasTable(CREDENTIALS)) {
    if (!(await knex.schema.hasColumn(CREDENTIALS, "serviceType"))) {
      await knex.schema.alterTable(CREDENTIALS, (t) => {
        t.string("serviceType", 16).notNullable().defaultTo("http");
        t.string("transport", 24).nullable();
        t.jsonb("allowedTools").nullable();
      });
    }
  }
  if (await knex.schema.hasTable(SESSION_LOGS)) {
    if (!(await knex.schema.hasColumn(SESSION_LOGS, "serviceType"))) {
      await knex.schema.alterTable(SESSION_LOGS, (t) => {
        t.string("serviceType", 16).nullable();
        t.jsonb("mcp").nullable();
      });
    }
  }
}

export async function down(knex: Knex): Promise<void> {
  if ((await knex.schema.hasTable(SESSION_LOGS)) && (await knex.schema.hasColumn(SESSION_LOGS, "serviceType"))) {
    await knex.schema.alterTable(SESSION_LOGS, (t) => {
      t.dropColumn("serviceType");
      t.dropColumn("mcp");
    });
  }
  if ((await knex.schema.hasTable(CREDENTIALS)) && (await knex.schema.hasColumn(CREDENTIALS, "serviceType"))) {
    await knex.schema.alterTable(CREDENTIALS, (t) => {
      t.dropColumn("serviceType");
      t.dropColumn("transport");
      t.dropColumn("allowedTools");
    });
  }
}
