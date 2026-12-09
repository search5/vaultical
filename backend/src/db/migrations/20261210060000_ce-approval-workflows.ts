import { Knex } from "knex";

import { TableName } from "../schemas";

export async function up(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable("ce_approval_policies"))) {
    await knex.schema.createTable("ce_approval_policies", (t) => {
      t.uuid("id").primary().defaultTo(knex.raw("gen_random_uuid()"));
      t.string("projectId").notNullable().references("id").inTable(TableName.Project).onDelete("CASCADE");
      t.string("name").notNullable();
      t.string("policyType").notNullable();
      t.string("envSlug").notNullable();
      t.string("secretPath").notNullable().defaultTo("/");
      t.jsonb("approverUserIds").notNullable().defaultTo("[]");
      t.jsonb("approverGroupIds").notNullable().defaultTo("[]");
      t.integer("approvalsRequired").notNullable().defaultTo(1);
      t.boolean("allowSelfApproval").notNullable().defaultTo(false);
      t.string("enforcementLevel").notNullable().defaultTo("hard");
      t.boolean("bypassForMachineIdentities").notNullable().defaultTo(false);
      t.boolean("isActive").notNullable().defaultTo(true);
      t.timestamps(true, true);

      t.index(["projectId", "policyType", "envSlug"]);
    });
  }

  if (!(await knex.schema.hasTable("ce_approval_requests"))) {
    await knex.schema.createTable("ce_approval_requests", (t) => {
      t.uuid("id").primary().defaultTo(knex.raw("gen_random_uuid()"));
      t.string("projectId").notNullable().references("id").inTable(TableName.Project).onDelete("CASCADE");
      t.uuid("policyId").notNullable().references("id").inTable("ce_approval_policies").onDelete("CASCADE");
      t.string("requestType").notNullable();
      t.string("requesterType").notNullable().defaultTo("user");
      t.string("requesterId").notNullable();
      t.string("status").notNullable().defaultTo("open");
      t.text("justification").notNullable().defaultTo("");
      t.boolean("isTemporary").notNullable().defaultTo(true);
      t.integer("ttlMinutes").nullable();
      t.timestamp("expiresAt", { useTz: true }).nullable();
      t.binary("encryptedCommits").nullable();
      t.timestamp("mergedAt", { useTz: true }).nullable();
      t.uuid("mergedByUserId").nullable();
      t.timestamps(true, true);

      t.index(["projectId", "status"]);
    });
  }

  if (!(await knex.schema.hasTable("ce_approval_reviews"))) {
    await knex.schema.createTable("ce_approval_reviews", (t) => {
      t.uuid("id").primary().defaultTo(knex.raw("gen_random_uuid()"));
      t.uuid("requestId").notNullable().references("id").inTable("ce_approval_requests").onDelete("CASCADE");
      t.uuid("reviewerUserId").notNullable();
      t.string("decision").notNullable();
      t.text("comment").nullable();
      t.timestamp("createdAt", { useTz: true }).notNullable().defaultTo(knex.fn.now());

      t.unique(["requestId", "reviewerUserId"]);
    });
  }

  if (!(await knex.schema.hasTable("ce_access_grants"))) {
    await knex.schema.createTable("ce_access_grants", (t) => {
      t.uuid("id").primary().defaultTo(knex.raw("gen_random_uuid()"));
      t.string("projectId").notNullable().references("id").inTable(TableName.Project).onDelete("CASCADE");
      t.uuid("requestId").notNullable().references("id").inTable("ce_approval_requests").onDelete("CASCADE");
      t.string("granteeType").notNullable().defaultTo("user");
      t.string("granteeId").notNullable();
      t.string("envSlug").notNullable();
      t.string("secretPath").notNullable().defaultTo("/");
      t.jsonb("actions").notNullable().defaultTo("[]");
      t.timestamp("expiresAt", { useTz: true }).notNullable();
      t.timestamp("revokedAt", { useTz: true }).nullable();
      t.timestamp("createdAt", { useTz: true }).notNullable().defaultTo(knex.fn.now());

      t.index(["granteeType", "granteeId", "expiresAt"]);
    });
  }

  if (!(await knex.schema.hasTable("ce_org_additional_privileges"))) {
    await knex.schema.createTable("ce_org_additional_privileges", (t) => {
      t.uuid("id").primary().defaultTo(knex.raw("gen_random_uuid()"));
      t.uuid("orgId").notNullable().references("id").inTable(TableName.Organization).onDelete("CASCADE");
      t.string("actorType").notNullable();
      t.uuid("actorId").notNullable();
      t.string("slug").notNullable();
      t.jsonb("permissions").notNullable().defaultTo("[]");
      t.boolean("isTemporary").notNullable().defaultTo(false);
      t.string("temporaryRange").nullable();
      t.timestamp("temporaryAccessEndTime", { useTz: true }).nullable();
      t.timestamps(true, true);

      t.unique(["orgId", "actorType", "actorId", "slug"]);
      t.index(["orgId", "temporaryAccessEndTime"]);
    });
  }
}

export async function down(knex: Knex): Promise<void> {
  await knex.schema.dropTableIfExists("ce_org_additional_privileges");
  await knex.schema.dropTableIfExists("ce_access_grants");
  await knex.schema.dropTableIfExists("ce_approval_reviews");
  await knex.schema.dropTableIfExists("ce_approval_requests");
  await knex.schema.dropTableIfExists("ce_approval_policies");
}
