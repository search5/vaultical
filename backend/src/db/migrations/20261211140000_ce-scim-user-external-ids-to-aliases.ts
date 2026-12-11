import { Knex } from "knex";

export async function up(knex: Knex): Promise<void> {
  if (!(await knex.schema.hasTable("ce_scim_external_ids"))) return;

  await knex.raw(`
    INSERT INTO user_aliases ("userId", "orgId", "aliasType", "externalId", emails, "isEmailVerified")
    SELECT ext."resourceId", ext."orgId", 'saml', ext."externalId",
           CASE WHEN u.email IS NULL THEN ARRAY[]::text[] ELSE ARRAY[u.email] END, true
    FROM ce_scim_external_ids ext
    JOIN users u ON u.id = ext."resourceId"
    WHERE ext."resourceType" = 'User'
      AND NOT EXISTS (
        SELECT 1 FROM user_aliases ua
        WHERE ua."userId" = ext."resourceId" AND ua."orgId" = ext."orgId"
          AND ua."aliasType" = 'saml' AND ua."externalId" = ext."externalId"
      )
  `);
  await knex("ce_scim_external_ids").where({ resourceType: "User" }).del();
}

export async function down(): Promise<void> {
  // SCIM-written aliases cannot be told apart from SSO aliases, so there is nothing to move back.
}
