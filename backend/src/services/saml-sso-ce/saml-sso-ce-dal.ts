import { Knex } from "knex";

import { TDbClient } from "@app/db";
import { TableName } from "@app/db/schemas";
import { DatabaseError } from "@app/lib/errors";

const CE_SAML_CONFIGS_TABLE = "ce_saml_configs";

export type TCeSamlConfigRow = {
  id: string;
  orgId: string;
  isActive: boolean;
  displayName: string;
  entryPoint: string;
  issuer: string;
  idpIssuer: string | null;
  encryptedIdpCert: Buffer;
  certFingerprint: string | null;
  certNotAfter: Date | null;
  emailAttribute: string;
  firstNameAttribute: string;
  lastNameAttribute: string;
  groupsAttribute: string;
  allowedEmailDomains: string | null;
  manageGroupMemberships: boolean;
  allowIdpInitiated: boolean;
  wantAssertionsSigned: boolean;
  enforceSso?: boolean;
  autoProvisionUsers?: boolean;
  pruneRemovedGroupMemberships?: boolean;
  createdAt: Date;
  updatedAt: Date;
};

export type TCeSamlConfigUpsertData = {
  isActive: boolean;
  displayName: string;
  entryPoint: string;
  issuer: string;
  idpIssuer: string | null;
  encryptedIdpCert?: Buffer;
  certFingerprint?: string | null;
  certNotAfter?: Date | null;
  emailAttribute: string;
  firstNameAttribute: string;
  lastNameAttribute: string;
  groupsAttribute: string;
  allowedEmailDomains: string | null;
  manageGroupMemberships: boolean;
  allowIdpInitiated: boolean;
  wantAssertionsSigned: boolean;
  enforceSso?: boolean;
  autoProvisionUsers?: boolean;
  pruneRemovedGroupMemberships?: boolean;
};

export type TSamlSsoCeDALFactory = ReturnType<typeof samlSsoCeDALFactory>;

export const samlSsoCeDALFactory = (db: TDbClient) => {
  const findByOrgId = async (orgId: string, tx?: Knex): Promise<TCeSamlConfigRow | null> => {
    try {
      const row = await (tx || db.replicaNode())<TCeSamlConfigRow>(CE_SAML_CONFIGS_TABLE)
        .where({ orgId })
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeSamlFindByOrgId" });
    }
  };

  const findByOrgSlug = async (
    orgSlug: string,
    tx?: Knex
  ): Promise<{ config: TCeSamlConfigRow; orgSlug: string } | null> => {
    try {
      const conn = tx || db.replicaNode();
      const org = await conn(TableName.Organization)
        .where({ slug: orgSlug })
        .first<{ id: string; slug: string }>("id", "slug");
      if (!org) return null;
      const config = await conn<TCeSamlConfigRow>(CE_SAML_CONFIGS_TABLE)
        .where({ orgId: org.id })
        .first();
      if (!config) return null;
      return { config, orgSlug: org.slug };
    } catch (error) {
      throw new DatabaseError({ error, name: "CeSamlFindByOrgSlug" });
    }
  };

  const findActiveByEmailDomain = async (
    domain: string,
    tx?: Knex
  ): Promise<{ config: TCeSamlConfigRow; orgSlug: string } | null> => {
    try {
      const normalized = domain.trim().toLowerCase().replace(/^@/, "");
      if (!normalized) return null;
      const conn = tx || db.replicaNode();
      const rows = await conn<TCeSamlConfigRow>(CE_SAML_CONFIGS_TABLE)
        .join(TableName.Organization, `${CE_SAML_CONFIGS_TABLE}.orgId`, `${TableName.Organization}.id`)
        .where(`${CE_SAML_CONFIGS_TABLE}.isActive`, true)
        .whereNotNull(`${CE_SAML_CONFIGS_TABLE}.allowedEmailDomains`)
        .select<(TCeSamlConfigRow & { orgSlug: string })[]>(
          `${CE_SAML_CONFIGS_TABLE}.*`,
          `${TableName.Organization}.slug as orgSlug`
        );

      for (const row of rows) {
        const domains = (row.allowedEmailDomains ?? "")
          .split(",")
          .map((d) => d.trim().toLowerCase().replace(/^@/, ""))
          .filter(Boolean);
        if (domains.includes(normalized)) {
          const { orgSlug, ...config } = row;
          return { config, orgSlug };
        }
      }
      return null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeSamlFindActiveByEmailDomain" });
    }
  };

  const upsert = async (
    orgId: string,
    data: TCeSamlConfigUpsertData,
    tx?: Knex
  ): Promise<TCeSamlConfigRow> => {
    try {
      const conn = tx || db;
      const existing = await conn<TCeSamlConfigRow>(CE_SAML_CONFIGS_TABLE)
        .where({ orgId })
        .first();

      if (existing) {
        const updatePayload: Record<string, unknown> = {
          isActive: data.isActive,
          displayName: data.displayName,
          entryPoint: data.entryPoint,
          issuer: data.issuer,
          idpIssuer: data.idpIssuer,
          emailAttribute: data.emailAttribute,
          firstNameAttribute: data.firstNameAttribute,
          lastNameAttribute: data.lastNameAttribute,
          groupsAttribute: data.groupsAttribute,
          allowedEmailDomains: data.allowedEmailDomains,
          manageGroupMemberships: data.manageGroupMemberships,
          allowIdpInitiated: data.allowIdpInitiated,
          wantAssertionsSigned: data.wantAssertionsSigned,
          updatedAt: new Date()
        };
        if (data.encryptedIdpCert !== undefined) {
          updatePayload.encryptedIdpCert = data.encryptedIdpCert;
          updatePayload.certFingerprint = data.certFingerprint ?? null;
          updatePayload.certNotAfter = data.certNotAfter ?? null;
        }
        const [updated] = await conn<TCeSamlConfigRow>(CE_SAML_CONFIGS_TABLE)
          .where({ id: existing.id })
          .update(updatePayload)
          .returning("*");
        return updated;
      }

      if (!data.encryptedIdpCert) {
        throw new Error("encryptedIdpCert is required for initial SAML config creation");
      }

      const [created] = await conn<TCeSamlConfigRow>(CE_SAML_CONFIGS_TABLE)
        .insert({
          orgId,
          ...data,
          encryptedIdpCert: data.encryptedIdpCert,
          certFingerprint: data.certFingerprint ?? null,
          certNotAfter: data.certNotAfter ?? null
        })
        .returning("*");
      return created;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeSamlUpsert" });
    }
  };

  const deleteByOrgId = async (orgId: string, tx?: Knex): Promise<boolean> => {
    try {
      const deleted = await (tx || db)(CE_SAML_CONFIGS_TABLE).where({ orgId }).del();
      return deleted > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeSamlDeleteByOrgId" });
    }
  };

  return {
    findByOrgId,
    findByOrgSlug,
    findActiveByEmailDomain,
    upsert,
    deleteByOrgId
  };
};
