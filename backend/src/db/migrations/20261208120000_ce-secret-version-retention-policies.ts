import { Knex } from "knex";

import { TableName } from "../schemas";
import { createOnUpdateTrigger, dropOnUpdateTrigger } from "../utils";

const CE_SECRET_VERSION_RETENTION_TABLE = "ce_secret_version_retention_policies";

export async function up(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable(CE_SECRET_VERSION_RETENTION_TABLE))) {
    await knex.schema.createTable(CE_SECRET_VERSION_RETENTION_TABLE, (t) => {
      t.string("projectId", 36).primary().notNullable();
      t.foreign("projectId").references("id").inTable(TableName.Project).onDelete("CASCADE");
      t.integer("maxVersions").nullable();
      t.integer("retentionDays").nullable();
      t.timestamps(true, true, true);
    });

    await createOnUpdateTrigger(knex, CE_SECRET_VERSION_RETENTION_TABLE);
  }
}

export async function down(knex: Knex): Promise<void> {
  await knex.schema.dropTableIfExists(CE_SECRET_VERSION_RETENTION_TABLE);
  await dropOnUpdateTrigger(knex, CE_SECRET_VERSION_RETENTION_TABLE);
}
