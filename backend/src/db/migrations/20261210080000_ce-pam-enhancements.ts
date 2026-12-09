import { Knex } from "knex";

import { TableName } from "../schemas";

export async function up(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable("ce_pam_settings"))) {
    await knex.schema.createTable("ce_pam_settings", (t) => {
      t.uuid("orgId").primary().references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.string("recordingStorageBackend").notNullable().defaultTo("db");
      t.integer("recordingRetentionDays").notNullable().defaultTo(90);
      t.string("s3Bucket").nullable();
      t.string("s3Region").nullable();
      t.string("s3Endpoint").nullable();
      t.boolean("s3ForcePathStyle").notNullable().defaultTo(false);
      t.binary("encryptedS3Credentials").nullable();
      t.timestamps(true, true);
    });
  }

  if (!(await knex.schema.hasTable("ce_pam_approval_policies"))) {
    await knex.schema.createTable("ce_pam_approval_policies", (t) => {
      t.uuid("id").primary().defaultTo(knex.raw("gen_random_uuid()"));
      t.uuid("orgId").notNullable().references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.string("name").notNullable();
      t.string("targetType").notNullable().defaultTo("account");
      t.uuid("targetId").notNullable();
      t.jsonb("approverUserIds").notNullable().defaultTo("[]");
      t.jsonb("approverGroupIds").notNullable().defaultTo("[]");
      t.integer("approvalsRequired").notNullable().defaultTo(1);
      t.boolean("allowSelfApproval").notNullable().defaultTo(false);
      t.integer("maxTtlMinutes").notNullable().defaultTo(120);
      t.boolean("isActive").notNullable().defaultTo(true);
      t.timestamps(true, true);

      t.index(["orgId", "targetType", "targetId"]);
    });
  }

  if (!(await knex.schema.hasTable("ce_pam_access_request_reviews"))) {
    await knex.schema.createTable("ce_pam_access_request_reviews", (t) => {
      t.uuid("id").primary().defaultTo(knex.raw("gen_random_uuid()"));
      t.uuid("accessRequestId")
        .notNullable()
        .references("id")
        .inTable("ce_pam_access_requests")
        .onDelete("CASCADE");
      t.uuid("reviewerUserId").notNullable();
      t.string("decision").notNullable();
      t.text("comment").nullable();
      t.timestamp("createdAt", { useTz: true }).notNullable().defaultTo(knex.fn.now());

      t.unique(["accessRequestId", "reviewerUserId"]);
    });
  }

  if (await knex.schema.hasTable("ce_pam_resources")) {
    if (!(await knex.schema.hasColumn("ce_pam_resources", "gatewayId"))) {
      await knex.schema.alterTable("ce_pam_resources", (t) => {
        t.uuid("gatewayId").nullable();
      });
    }
  }
}

export async function down(knex: Knex): Promise<void> {
  if (await knex.schema.hasTable("ce_pam_resources")) {
    if (await knex.schema.hasColumn("ce_pam_resources", "gatewayId")) {
      await knex.schema.alterTable("ce_pam_resources", (t) => {
        t.dropColumn("gatewayId");
      });
    }
  }
  await knex.schema.dropTableIfExists("ce_pam_access_request_reviews");
  await knex.schema.dropTableIfExists("ce_pam_approval_policies");
  await knex.schema.dropTableIfExists("ce_pam_settings");
}
