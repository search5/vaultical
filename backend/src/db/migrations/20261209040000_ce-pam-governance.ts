import { Knex } from "knex";

import { TableName } from "../schemas";
import { createOnUpdateTrigger, dropOnUpdateTrigger } from "../utils";

const CE_PAM_DISCOVERY_SOURCES = "ce_pam_discovery_sources";
const CE_PAM_DISCOVERED_ASSETS = "ce_pam_discovered_assets";
const CE_PAM_DEVICE_POSTURE_POLICIES = "ce_pam_device_posture_policies";

export async function up(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable(CE_PAM_DISCOVERY_SOURCES))) {
    await knex.schema.createTable(CE_PAM_DISCOVERY_SOURCES, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.uuid("orgId").notNullable();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.string("name", 128).notNullable();
      t.string("provider", 32).notNullable();
      t.jsonb("config").notNullable().defaultTo(JSON.stringify({}));
      t.timestamp("lastScannedAt").nullable();
      t.timestamps(true, true, true);
      t.index(["orgId"]);
    });
    await createOnUpdateTrigger(knex, CE_PAM_DISCOVERY_SOURCES);
  }

  if (!(await knex.schema.hasTable(CE_PAM_DISCOVERED_ASSETS))) {
    await knex.schema.createTable(CE_PAM_DISCOVERED_ASSETS, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.uuid("orgId").notNullable();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.uuid("sourceId").notNullable();
      t.foreign("sourceId")
        .references("id")
        .inTable(CE_PAM_DISCOVERY_SOURCES)
        .onDelete("CASCADE");
      t.string("name", 128).notNullable();
      t.string("resourceType", 32).notNullable();
      t.string("host", 512).notNullable();
      t.integer("port").notNullable();
      t.jsonb("metadata").notNullable().defaultTo(JSON.stringify({}));
      t.string("status", 32).notNullable().defaultTo("discovered");
      t.uuid("importedResourceId").nullable();
      t.foreign("importedResourceId")
        .references("id")
        .inTable("ce_pam_resources")
        .onDelete("SET NULL");
      t.timestamps(true, true, true);
      t.index(["orgId", "sourceId"]);
    });
    await createOnUpdateTrigger(knex, CE_PAM_DISCOVERED_ASSETS);
  }

  if (!(await knex.schema.hasTable(CE_PAM_DEVICE_POSTURE_POLICIES))) {
    await knex.schema.createTable(CE_PAM_DEVICE_POSTURE_POLICIES, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.uuid("orgId").notNullable();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.string("name", 128).notNullable();
      t.boolean("isActive").notNullable().defaultTo(true);
      t.jsonb("rules").notNullable().defaultTo(JSON.stringify({}));
      t.timestamps(true, true, true);
      t.index(["orgId"]);
    });
    await createOnUpdateTrigger(knex, CE_PAM_DEVICE_POSTURE_POLICIES);
  }
}

export async function down(knex: Knex): Promise<void> {
  await knex.schema.dropTableIfExists(CE_PAM_DEVICE_POSTURE_POLICIES);
  await dropOnUpdateTrigger(knex, CE_PAM_DEVICE_POSTURE_POLICIES);
  await knex.schema.dropTableIfExists(CE_PAM_DISCOVERED_ASSETS);
  await dropOnUpdateTrigger(knex, CE_PAM_DISCOVERED_ASSETS);
  await knex.schema.dropTableIfExists(CE_PAM_DISCOVERY_SOURCES);
  await dropOnUpdateTrigger(knex, CE_PAM_DISCOVERY_SOURCES);
}
