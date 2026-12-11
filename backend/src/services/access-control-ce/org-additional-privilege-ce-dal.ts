import { TDbClient } from "@app/db";
import { DatabaseError } from "@app/lib/errors";

export type TCeOrgAdditionalPrivilegeRow = {
  id: string;
  orgId: string;
  actorType: "user" | "identity";
  actorId: string;
  slug: string;
  permissions: unknown[];
  isTemporary: boolean;
  temporaryRange: string | null;
  temporaryAccessEndTime: Date | null;
  createdAt: Date;
  updatedAt: Date;
};

const parseJsonArray = <T>(val: unknown): T[] => {
  if (Array.isArray(val)) return val as T[];
  if (typeof val === "string") {
    try {
      const parsed = JSON.parse(val) as unknown;
      return Array.isArray(parsed) ? (parsed as T[]) : [];
    } catch {
      return [];
    }
  }
  return [];
};

const normalizeOrgPrivilege = (row: TCeOrgAdditionalPrivilegeRow): TCeOrgAdditionalPrivilegeRow => ({
  ...row,
  permissions: parseJsonArray<unknown>(row.permissions)
});

export type TOrgAdditionalPrivilegeCeDALFactory = ReturnType<typeof orgAdditionalPrivilegeCeDALFactory>;

export const orgAdditionalPrivilegeCeDALFactory = (db: TDbClient) => {
  const cleanupExpired = async (now = new Date()): Promise<number> => {
    try {
      return await db("ce_org_additional_privileges")
        .where({ isTemporary: true })
        .whereNotNull("temporaryAccessEndTime")
        .andWhere("temporaryAccessEndTime", "<=", now)
        .del();
    } catch (error) {
      throw new DatabaseError({ error, name: "CeOrgCleanupExpiredPrivileges" });
    }
  };

  const listOrgAdditionalPrivileges = async (orgId: string): Promise<TCeOrgAdditionalPrivilegeRow[]> => {
    try {
      const rows = await db
        .replicaNode()<TCeOrgAdditionalPrivilegeRow>("ce_org_additional_privileges")
        .where({ orgId })
        .orderBy("created_at", "desc");
      return rows.map(normalizeOrgPrivilege);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeOrgListAdditionalPrivileges" });
    }
  };

  const createOrgAdditionalPrivilege = async (
    data: Omit<TCeOrgAdditionalPrivilegeRow, "id" | "createdAt" | "updatedAt">
  ): Promise<TCeOrgAdditionalPrivilegeRow> => {
    try {
      const [row] = await db<TCeOrgAdditionalPrivilegeRow>("ce_org_additional_privileges")
        .insert({
          ...data,
          permissions: JSON.stringify(data.permissions) as unknown as unknown[]
        })
        .returning("*");
      return normalizeOrgPrivilege(row);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeOrgCreateAdditionalPrivilege" });
    }
  };

  const deleteOrgAdditionalPrivilege = async (orgId: string, id: string): Promise<boolean> => {
    try {
      const count = await db("ce_org_additional_privileges").where({ orgId, id }).del();
      return count > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeOrgDeleteAdditionalPrivilege" });
    }
  };

  return {
    cleanupExpired,
    listOrgAdditionalPrivileges,
    createOrgAdditionalPrivilege,
    deleteOrgAdditionalPrivilege
  };
};
