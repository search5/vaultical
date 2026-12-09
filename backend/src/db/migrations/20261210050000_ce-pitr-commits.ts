import { Knex } from "knex";

import { TableName } from "../schemas";

export async function up(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable("ce_pitr_commits"))) {
    await knex.schema.createTable("ce_pitr_commits", (t) => {
      t.uuid("id").primary().defaultTo(knex.raw("gen_random_uuid()"));
      t.string("projectId").notNullable().references("id").inTable(TableName.Project).onDelete("CASCADE");
      t.string("envSlug").notNullable();
      t.uuid("folderId").notNullable();
      t.string("secretPath").notNullable().defaultTo("/");
      t.bigInteger("commitNumber").notNullable();
      t.string("actorType").notNullable().defaultTo("user");
      t.string("actorId").notNullable();
      t.string("message").notNullable().defaultTo("");
      t.integer("changesCount").notNullable().defaultTo(0);
      t.timestamp("createdAt", { useTz: true }).notNullable().defaultTo(knex.fn.now());

      t.unique(["projectId", "envSlug", "folderId", "commitNumber"]);
      t.index(["projectId", "envSlug", "secretPath", "commitNumber"]);
    });
  }

  if (!(await knex.schema.hasTable("ce_pitr_commit_changes"))) {
    await knex.schema.createTable("ce_pitr_commit_changes", (t) => {
      t.uuid("id").primary().defaultTo(knex.raw("gen_random_uuid()"));
      t.uuid("commitId").notNullable().references("id").inTable("ce_pitr_commits").onDelete("CASCADE");
      t.string("secretKey").notNullable();
      t.string("changeType").notNullable();
      t.uuid("secretVersionId").nullable();
      t.uuid("previousVersionId").nullable();
      t.binary("encryptedSnapshot").nullable();
      t.timestamp("createdAt", { useTz: true }).notNullable().defaultTo(knex.fn.now());

      t.index(["commitId"]);
    });
  }

  if (await knex.schema.hasTable("ce_secret_version_retention_policies")) {
    const hasMaxPitr = await knex.schema.hasColumn("ce_secret_version_retention_policies", "maxPitrCommits");
    if (!hasMaxPitr) {
      await knex.schema.alterTable("ce_secret_version_retention_policies", (t) => {
        t.integer("maxPitrCommits").nullable();
        t.integer("pitrRetentionDays").nullable();
      });
    }
  }
}

export async function down(knex: Knex): Promise<void> {
  if (await knex.schema.hasTable("ce_secret_version_retention_policies")) {
    const hasMaxPitr = await knex.schema.hasColumn("ce_secret_version_retention_policies", "maxPitrCommits");
    if (hasMaxPitr) {
      await knex.schema.alterTable("ce_secret_version_retention_policies", (t) => {
        t.dropColumn("maxPitrCommits");
        t.dropColumn("pitrRetentionDays");
      });
    }
  }
  await knex.schema.dropTableIfExists("ce_pitr_commit_changes");
  await knex.schema.dropTableIfExists("ce_pitr_commits");
}
