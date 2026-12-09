import { Knex } from "knex";

import { TableName } from "../schemas";
import { createOnUpdateTrigger, dropOnUpdateTrigger } from "../utils";

const CE_PAM_FOLDERS = "ce_pam_folders";
const CE_PAM_RESOURCES = "ce_pam_resources";
const CE_PAM_ACCOUNTS = "ce_pam_accounts";
const CE_PAM_ACCOUNT_TEMPLATES = "ce_pam_account_templates";

export async function up(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable(CE_PAM_FOLDERS))) {
    await knex.schema.createTable(CE_PAM_FOLDERS, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.uuid("orgId").notNullable();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.uuid("parentId").nullable();
      t.foreign("parentId").references("id").inTable(CE_PAM_FOLDERS).onDelete("CASCADE");
      t.string("name", 128).notNullable();
      t.string("description", 512).nullable();
      t.timestamps(true, true, true);
      t.index(["orgId"]);
    });
    await createOnUpdateTrigger(knex, CE_PAM_FOLDERS);
  }

  if (!(await knex.schema.hasTable(CE_PAM_RESOURCES))) {
    await knex.schema.createTable(CE_PAM_RESOURCES, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.uuid("orgId").notNullable();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.uuid("folderId").nullable();
      t.foreign("folderId").references("id").inTable(CE_PAM_FOLDERS).onDelete("SET NULL");
      t.string("name", 128).notNullable();
      t.string("resourceType", 32).notNullable();
      t.string("host", 512).notNullable();
      t.integer("port").notNullable();
      t.jsonb("connectionConfig").notNullable().defaultTo(JSON.stringify({}));
      t.text("caCert").nullable();
      t.boolean("tlsRejectUnauthorized").notNullable().defaultTo(true);
      t.string("healthStatus", 32).notNullable().defaultTo("unknown");
      t.string("healthMessage", 512).nullable();
      t.timestamp("lastCheckedAt").nullable();
      t.timestamps(true, true, true);
      t.index(["orgId"]);
    });
    await createOnUpdateTrigger(knex, CE_PAM_RESOURCES);
  }

  if (!(await knex.schema.hasTable(CE_PAM_ACCOUNTS))) {
    await knex.schema.createTable(CE_PAM_ACCOUNTS, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.uuid("orgId").notNullable();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.uuid("resourceId").notNullable();
      t.foreign("resourceId").references("id").inTable(CE_PAM_RESOURCES).onDelete("CASCADE");
      t.string("name", 128).notNullable();
      t.string("username", 256).notNullable();
      t.string("authType", 32).notNullable().defaultTo("password");
      t.binary("encryptedCredentials").notNullable();
      t.boolean("rotationEnabled").notNullable().defaultTo(false);
      t.integer("rotationIntervalDays").nullable();
      t.timestamp("lastRotatedAt").nullable();
      t.timestamp("nextRotationAt").nullable();
      t.boolean("requireApproval").notNullable().defaultTo(false);
      t.integer("maxSessionTtlMinutes").notNullable().defaultTo(60);
      t.jsonb("policyConfig").notNullable().defaultTo(JSON.stringify({}));
      t.timestamps(true, true, true);
      t.index(["orgId", "resourceId"]);
    });
    await createOnUpdateTrigger(knex, CE_PAM_ACCOUNTS);
  }

  if (!(await knex.schema.hasTable(CE_PAM_ACCOUNT_TEMPLATES))) {
    await knex.schema.createTable(CE_PAM_ACCOUNT_TEMPLATES, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.uuid("orgId").notNullable();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.string("name", 128).notNullable();
      t.string("resourceType", 32).notNullable();
      t.jsonb("defaults").notNullable().defaultTo(JSON.stringify({}));
      t.timestamps(true, true, true);
      t.index(["orgId"]);
    });
    await createOnUpdateTrigger(knex, CE_PAM_ACCOUNT_TEMPLATES);
  }
}

export async function down(knex: Knex): Promise<void> {
  await knex.schema.dropTableIfExists(CE_PAM_ACCOUNT_TEMPLATES);
  await dropOnUpdateTrigger(knex, CE_PAM_ACCOUNT_TEMPLATES);
  await knex.schema.dropTableIfExists(CE_PAM_ACCOUNTS);
  await dropOnUpdateTrigger(knex, CE_PAM_ACCOUNTS);
  await knex.schema.dropTableIfExists(CE_PAM_RESOURCES);
  await dropOnUpdateTrigger(knex, CE_PAM_RESOURCES);
  await knex.schema.dropTableIfExists(CE_PAM_FOLDERS);
  await dropOnUpdateTrigger(knex, CE_PAM_FOLDERS);
}
