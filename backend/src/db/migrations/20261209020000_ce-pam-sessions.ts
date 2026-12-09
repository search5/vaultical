import { Knex } from "knex";

import { TableName } from "../schemas";
import { createOnUpdateTrigger, dropOnUpdateTrigger } from "../utils";

const CE_PAM_ACCESS_REQUESTS = "ce_pam_access_requests";
const CE_PAM_SESSIONS = "ce_pam_sessions";

export async function up(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable(CE_PAM_ACCESS_REQUESTS))) {
    await knex.schema.createTable(CE_PAM_ACCESS_REQUESTS, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.uuid("orgId").notNullable();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.uuid("accountId").notNullable();
      t.foreign("accountId").references("id").inTable("ce_pam_accounts").onDelete("CASCADE");
      t.uuid("requesterUserId").notNullable();
      t.foreign("requesterUserId").references("id").inTable(TableName.Users).onDelete("CASCADE");
      t.string("status", 32).notNullable().defaultTo("pending");
      t.string("justification", 1024).notNullable();
      t.integer("ttlMinutes").notNullable().defaultTo(60);
      t.boolean("isBreakGlass").notNullable().defaultTo(false);
      t.uuid("approverUserId").nullable();
      t.foreign("approverUserId").references("id").inTable(TableName.Users).onDelete("SET NULL");
      t.string("reviewComment", 512).nullable();
      t.timestamp("reviewedAt").nullable();
      t.timestamp("expiresAt").nullable();
      t.timestamps(true, true, true);
      t.index(["orgId", "status"]);
    });
    await createOnUpdateTrigger(knex, CE_PAM_ACCESS_REQUESTS);
  }

  if (!(await knex.schema.hasTable(CE_PAM_SESSIONS))) {
    await knex.schema.createTable(CE_PAM_SESSIONS, (t) => {
      t.uuid("id", { primaryKey: true }).defaultTo(knex.fn.uuid());
      t.uuid("orgId").notNullable();
      t.foreign("orgId").references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.uuid("accountId").notNullable();
      t.foreign("accountId").references("id").inTable("ce_pam_accounts").onDelete("CASCADE");
      t.uuid("userId").notNullable();
      t.foreign("userId").references("id").inTable(TableName.Users).onDelete("CASCADE");
      t.uuid("accessRequestId").nullable();
      t.foreign("accessRequestId")
        .references("id")
        .inTable(CE_PAM_ACCESS_REQUESTS)
        .onDelete("SET NULL");
      t.string("protocol", 32).notNullable();
      t.string("status", 32).notNullable().defaultTo("active");
      t.string("clientIp", 128).nullable();
      t.timestamp("startedAt").notNullable().defaultTo(knex.fn.now());
      t.timestamp("endedAt").nullable();
      t.timestamp("expiresAt").notNullable();
      t.uuid("terminatedByUserId").nullable();
      t.foreign("terminatedByUserId").references("id").inTable(TableName.Users).onDelete("SET NULL");
      t.index(["orgId", "status"]);
    });
  }
}

export async function down(knex: Knex): Promise<void> {
  await knex.schema.dropTableIfExists(CE_PAM_SESSIONS);
  await knex.schema.dropTableIfExists(CE_PAM_ACCESS_REQUESTS);
  await dropOnUpdateTrigger(knex, CE_PAM_ACCESS_REQUESTS);
}
