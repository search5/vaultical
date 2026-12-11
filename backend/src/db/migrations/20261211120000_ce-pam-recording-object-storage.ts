import { Knex } from "knex";

import { TableName } from "../schemas";

export async function up(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable("ce_pam_settings"))) return;

  await knex.schema.alterTable("ce_pam_settings", (t) => {
    t.string("recordingStorageType").nullable();
    t.uuid("storageAppConnectionId").nullable().references("id").inTable(TableName.AppConnection).onDelete("SET NULL");
    t.string("storageBucket").nullable();
    t.string("storageRegion").nullable();
    t.string("storageKeyPrefix").nullable();
  });

  await knex("ce_pam_settings").where({ recordingStorageBackend: "s3" }).update({ recordingStorageBackend: "db" });

  await knex.schema.alterTable("ce_pam_settings", (t) => {
    t.dropColumn("s3Bucket");
    t.dropColumn("s3Region");
    t.dropColumn("s3Endpoint");
    t.dropColumn("s3ForcePathStyle");
    t.dropColumn("encryptedS3Credentials");
  });
}

export async function down(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable("ce_pam_settings"))) return;

  await knex.schema.alterTable("ce_pam_settings", (t) => {
    t.string("s3Bucket").nullable();
    t.string("s3Region").nullable();
    t.string("s3Endpoint").nullable();
    t.boolean("s3ForcePathStyle").notNullable().defaultTo(false);
    t.binary("encryptedS3Credentials").nullable();
  });

  await knex("ce_pam_settings")
    .where({ recordingStorageBackend: "object-storage" })
    .update({ recordingStorageBackend: "db" });

  await knex.schema.alterTable("ce_pam_settings", (t) => {
    t.dropColumn("recordingStorageType");
    t.dropColumn("storageAppConnectionId");
    t.dropColumn("storageBucket");
    t.dropColumn("storageRegion");
    t.dropColumn("storageKeyPrefix");
  });
}
