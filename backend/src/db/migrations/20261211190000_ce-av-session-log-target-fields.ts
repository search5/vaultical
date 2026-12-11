import { Knex } from "knex";

const SESSION_LOGS = "ce_av_session_logs";

export async function up(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable(SESSION_LOGS))) return;
  if (!(await knex.schema.hasColumn(SESSION_LOGS, "host"))) {
    await knex.schema.alterTable(SESSION_LOGS, (t) => {
      t.string("host", 255).nullable();
      t.integer("port").nullable();
      t.text("path").nullable();
    });
  }
}

export async function down(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable(SESSION_LOGS)) || !(await knex.schema.hasColumn(SESSION_LOGS, "host"))) return;
  await knex.schema.alterTable(SESSION_LOGS, (t) => {
    t.dropColumn("host");
    t.dropColumn("port");
    t.dropColumn("path");
  });
}
