import { Knex } from "knex";

import { TDbClient } from "@app/db";
import { TableName } from "@app/db/schemas";
import { DatabaseError } from "@app/lib/errors";

import { TCeOAuth2ConfigurationType, TCeOAuth2ProtocolMode } from "./oauth2-sso-ce-fns";

const CE_OAUTH2_CONFIGS_TABLE = "ce_oauth2_configs";

export type TCeOAuth2ConfigRow = {
  id: string;
  orgId: string;
  protocolMode: TCeOAuth2ProtocolMode;
  configurationType: TCeOAuth2ConfigurationType;
  isActive: boolean;
  displayName: string;
  discoveryUrl: string | null;
  issuer: string | null;
  authorizationEndpoint: string | null;
  tokenEndpoint: string | null;
  userinfoEndpoint: string | null;
  jwksUri: string | null;
  clientId: string;
  encryptedClientSecret: Buffer | null;
  scopes: string;
  emailClaim: string;
  nameClaim: string;
  groupsClaim: string;
  allowedEmailDomains: string | null;
  manageGroupMemberships: boolean;
  usePkce: boolean;
  enforceSso?: boolean;
  autoProvisionUsers?: boolean;
  pruneRemovedGroupMemberships?: boolean;
  createdAt: Date;
  updatedAt: Date;
};

export type TCeOAuth2ConfigUpsertData = {
  protocolMode: TCeOAuth2ProtocolMode;
  configurationType: TCeOAuth2ConfigurationType;
  isActive: boolean;
  displayName: string;
  discoveryUrl: string | null;
  issuer: string | null;
  authorizationEndpoint: string | null;
  tokenEndpoint: string | null;
  userinfoEndpoint: string | null;
  jwksUri: string | null;
  clientId: string;
  encryptedClientSecret?: Buffer | null;
  scopes: string;
  emailClaim: string;
  nameClaim: string;
  groupsClaim: string;
  allowedEmailDomains: string | null;
  manageGroupMemberships: boolean;
  usePkce: boolean;
  enforceSso?: boolean;
  autoProvisionUsers?: boolean;
  pruneRemovedGroupMemberships?: boolean;
};

export type TOAuth2SsoCeDALFactory = ReturnType<typeof oauth2SsoCeDALFactory>;

export const oauth2SsoCeDALFactory = (db: TDbClient) => {
  const findByOrgId = async (orgId: string, tx?: Knex): Promise<TCeOAuth2ConfigRow | null> => {
    try {
      const row = await (tx || db.replicaNode())<TCeOAuth2ConfigRow>(CE_OAUTH2_CONFIGS_TABLE)
        .where({ orgId })
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeOAuth2FindByOrgId" });
    }
  };

  const findByOrgSlug = async (
    orgSlug: string,
    tx?: Knex
  ): Promise<{ config: TCeOAuth2ConfigRow; orgSlug: string } | null> => {
    try {
      const conn = tx || db.replicaNode();
      const org = await conn(TableName.Organization)
        .where({ slug: orgSlug })
        .first<{ id: string; slug: string }>("id", "slug");
      if (!org) return null;
      const config = await conn<TCeOAuth2ConfigRow>(CE_OAUTH2_CONFIGS_TABLE)
        .where({ orgId: org.id })
        .first();
      if (!config) return null;
      return { config, orgSlug: org.slug };
    } catch (error) {
      throw new DatabaseError({ error, name: "CeOAuth2FindByOrgSlug" });
    }
  };

  const upsert = async (
    orgId: string,
    data: TCeOAuth2ConfigUpsertData,
    tx?: Knex
  ): Promise<TCeOAuth2ConfigRow> => {
    try {
      const conn = tx || db;
      const existing = await conn<TCeOAuth2ConfigRow>(CE_OAUTH2_CONFIGS_TABLE)
        .where({ orgId })
        .first();

      if (existing) {
        const updatePayload: Record<string, unknown> = {
          protocolMode: data.protocolMode,
          configurationType: data.configurationType,
          isActive: data.isActive,
          displayName: data.displayName,
          discoveryUrl: data.discoveryUrl,
          issuer: data.issuer,
          authorizationEndpoint: data.authorizationEndpoint,
          tokenEndpoint: data.tokenEndpoint,
          userinfoEndpoint: data.userinfoEndpoint,
          jwksUri: data.jwksUri,
          clientId: data.clientId,
          scopes: data.scopes,
          emailClaim: data.emailClaim,
          nameClaim: data.nameClaim,
          groupsClaim: data.groupsClaim,
          allowedEmailDomains: data.allowedEmailDomains,
          manageGroupMemberships: data.manageGroupMemberships,
          usePkce: data.usePkce,
          updatedAt: new Date()
        };
        if (data.encryptedClientSecret !== undefined) {
          updatePayload.encryptedClientSecret = data.encryptedClientSecret;
        }
        const [updated] = await conn<TCeOAuth2ConfigRow>(CE_OAUTH2_CONFIGS_TABLE)
          .where({ id: existing.id })
          .update(updatePayload)
          .returning("*");
        return updated;
      }

      const [created] = await conn<TCeOAuth2ConfigRow>(CE_OAUTH2_CONFIGS_TABLE)
        .insert({
          orgId,
          ...data,
          encryptedClientSecret: data.encryptedClientSecret ?? null
        })
        .returning("*");
      return created;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeOAuth2Upsert" });
    }
  };

  const deleteByOrgId = async (orgId: string, tx?: Knex): Promise<boolean> => {
    try {
      const deleted = await (tx || db)(CE_OAUTH2_CONFIGS_TABLE).where({ orgId }).del();
      return deleted > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeOAuth2DeleteByOrgId" });
    }
  };

  const findActiveByEmailDomain = async (
    domain: string,
    tx?: Knex
  ): Promise<{ config: TCeOAuth2ConfigRow; orgSlug: string } | null> => {
    try {
      const normalized = domain.trim().toLowerCase().replace(/^@/, "");
      if (!normalized) return null;
      const conn = tx || db.replicaNode();
      const rows = await conn<TCeOAuth2ConfigRow>(CE_OAUTH2_CONFIGS_TABLE)
        .join(TableName.Organization, `${CE_OAUTH2_CONFIGS_TABLE}.orgId`, `${TableName.Organization}.id`)
        .where(`${CE_OAUTH2_CONFIGS_TABLE}.isActive`, true)
        .whereNotNull(`${CE_OAUTH2_CONFIGS_TABLE}.allowedEmailDomains`)
        .select<(TCeOAuth2ConfigRow & { orgSlug: string })[]>(
          `${CE_OAUTH2_CONFIGS_TABLE}.*`,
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
      throw new DatabaseError({ error, name: "CeOAuth2FindActiveByEmailDomain" });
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
