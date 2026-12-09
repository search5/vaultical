import { TDbClient } from "@app/db";
import { DatabaseError } from "@app/lib/errors";

import {
  TCeApprovalDecision,
  TCeApprovalEnforcementLevel,
  TCeApprovalPolicyType,
  TCeApprovalRequestStatus
} from "./access-approval-ce-fns";

export type TCeApprovalPolicyRow = {
  id: string;
  projectId: string;
  name: string;
  policyType: TCeApprovalPolicyType;
  envSlug: string;
  secretPath: string;
  approverUserIds: string[];
  approverGroupIds: string[];
  approvalsRequired: number;
  allowSelfApproval: boolean;
  enforcementLevel: TCeApprovalEnforcementLevel;
  bypassForMachineIdentities: boolean;
  isActive: boolean;
  createdAt: Date;
  updatedAt: Date;
};

export type TCeApprovalRequestRow = {
  id: string;
  projectId: string;
  policyId: string;
  requestType: TCeApprovalPolicyType;
  requesterType: "user" | "identity";
  requesterId: string;
  status: TCeApprovalRequestStatus;
  justification: string;
  isTemporary: boolean;
  ttlMinutes: number | null;
  expiresAt: Date | null;
  encryptedCommits: Buffer | null;
  mergedAt: Date | null;
  mergedByUserId: string | null;
  createdAt: Date;
  updatedAt: Date;
};

export type TCeApprovalReviewRow = {
  id: string;
  requestId: string;
  reviewerUserId: string;
  decision: TCeApprovalDecision;
  comment: string | null;
  createdAt: Date;
};

export type TCeAccessGrantRow = {
  id: string;
  projectId: string;
  requestId: string;
  granteeType: "user" | "identity";
  granteeId: string;
  envSlug: string;
  secretPath: string;
  actions: string[];
  expiresAt: Date;
  revokedAt: Date | null;
  createdAt: Date;
};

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

const normalizePolicy = (row: TCeApprovalPolicyRow): TCeApprovalPolicyRow => ({
  ...row,
  approverUserIds: parseJsonArray<string>(row.approverUserIds),
  approverGroupIds: parseJsonArray<string>(row.approverGroupIds)
});

const normalizeGrant = (row: TCeAccessGrantRow): TCeAccessGrantRow => ({
  ...row,
  actions: parseJsonArray<string>(row.actions)
});

const normalizeOrgPrivilege = (row: TCeOrgAdditionalPrivilegeRow): TCeOrgAdditionalPrivilegeRow => ({
  ...row,
  permissions: parseJsonArray<unknown>(row.permissions)
});

export type TAccessApprovalCeDALFactory = ReturnType<typeof accessApprovalCeDALFactory>;

export const accessApprovalCeDALFactory = (db: TDbClient) => {
  const listPolicies = async (projectId: string): Promise<TCeApprovalPolicyRow[]> => {
    try {
      const rows = await db.replicaNode()<TCeApprovalPolicyRow>("ce_approval_policies")
        .where({ projectId })
        .orderBy("created_at", "desc");
      return rows.map(normalizePolicy);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeApprovalListPolicies" });
    }
  };

  const findPolicyById = async (
    projectId: string,
    policyId: string
  ): Promise<TCeApprovalPolicyRow | null> => {
    try {
      const row = await db.replicaNode()<TCeApprovalPolicyRow>("ce_approval_policies")
        .where({ projectId, id: policyId })
        .first();
      return row ? normalizePolicy(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeApprovalFindPolicy" });
    }
  };

  const createPolicy = async (
    data: Omit<TCeApprovalPolicyRow, "id" | "createdAt" | "updatedAt">
  ): Promise<TCeApprovalPolicyRow> => {
    try {
      const [row] = await db<TCeApprovalPolicyRow>("ce_approval_policies")
        .insert({
          ...data,
          approverUserIds: JSON.stringify(data.approverUserIds) as unknown as string[],
          approverGroupIds: JSON.stringify(data.approverGroupIds) as unknown as string[]
        })
        .returning("*");
      return normalizePolicy(row);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeApprovalCreatePolicy" });
    }
  };

  const updatePolicy = async (
    projectId: string,
    policyId: string,
    data: Partial<Omit<TCeApprovalPolicyRow, "id" | "projectId" | "createdAt" | "updatedAt">>
  ): Promise<TCeApprovalPolicyRow | null> => {
    try {
      const patch: Record<string, unknown> = { ...data, updated_at: new Date() };
      if (data.approverUserIds !== undefined) {
        patch.approverUserIds = JSON.stringify(data.approverUserIds);
      }
      if (data.approverGroupIds !== undefined) {
        patch.approverGroupIds = JSON.stringify(data.approverGroupIds);
      }
      const [row] = await db<TCeApprovalPolicyRow>("ce_approval_policies")
        .where({ projectId, id: policyId })
        .update(patch)
        .returning("*");
      return row ? normalizePolicy(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeApprovalUpdatePolicy" });
    }
  };

  const deletePolicy = async (projectId: string, policyId: string): Promise<boolean> => {
    try {
      const count = await db("ce_approval_policies").where({ projectId, id: policyId }).del();
      return count > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeApprovalDeletePolicy" });
    }
  };

  const listRequests = async (
    projectId: string,
    filter?: { status?: TCeApprovalRequestStatus; requestType?: TCeApprovalPolicyType }
  ): Promise<TCeApprovalRequestRow[]> => {
    try {
      const q = db.replicaNode()<TCeApprovalRequestRow>("ce_approval_requests").where({ projectId });
      if (filter?.status) q.andWhere({ status: filter.status });
      if (filter?.requestType) q.andWhere({ requestType: filter.requestType });
      return await q.orderBy("created_at", "desc").limit(200);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeApprovalListRequests" });
    }
  };

  const findRequestById = async (
    projectId: string,
    requestId: string
  ): Promise<TCeApprovalRequestRow | null> => {
    try {
      const row = await db.replicaNode()<TCeApprovalRequestRow>("ce_approval_requests")
        .where({ projectId, id: requestId })
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeApprovalFindRequest" });
    }
  };

  const createRequest = async (
    data: Omit<TCeApprovalRequestRow, "id" | "mergedAt" | "mergedByUserId" | "createdAt" | "updatedAt">
  ): Promise<TCeApprovalRequestRow> => {
    try {
      const [row] = await db<TCeApprovalRequestRow>("ce_approval_requests")
        .insert(data)
        .returning("*");
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeApprovalCreateRequest" });
    }
  };

  const updateRequestStatus = async (
    projectId: string,
    requestId: string,
    patch: Partial<Pick<TCeApprovalRequestRow, "status" | "mergedAt" | "mergedByUserId">>
  ): Promise<TCeApprovalRequestRow | null> => {
    try {
      const [row] = await db<TCeApprovalRequestRow>("ce_approval_requests")
        .where({ projectId, id: requestId })
        .update({ ...patch, updated_at: new Date() } as Record<string, unknown>)
        .returning("*");
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeApprovalUpdateRequestStatus" });
    }
  };

  const listReviews = async (requestId: string): Promise<TCeApprovalReviewRow[]> => {
    try {
      return await db.replicaNode()<TCeApprovalReviewRow>("ce_approval_reviews")
        .where({ requestId })
        .orderBy("createdAt", "asc");
    } catch (error) {
      throw new DatabaseError({ error, name: "CeApprovalListReviews" });
    }
  };

  const createReview = async (data: {
    requestId: string;
    reviewerUserId: string;
    decision: TCeApprovalDecision;
    comment?: string | null;
  }): Promise<TCeApprovalReviewRow> => {
    try {
      const [row] = await db<TCeApprovalReviewRow>("ce_approval_reviews")
        .insert({
          requestId: data.requestId,
          reviewerUserId: data.reviewerUserId,
          decision: data.decision,
          comment: data.comment ?? null
        })
        .returning("*");
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeApprovalCreateReview" });
    }
  };

  const createGrant = async (
    data: Omit<TCeAccessGrantRow, "id" | "revokedAt" | "createdAt">
  ): Promise<TCeAccessGrantRow> => {
    try {
      const [row] = await db<TCeAccessGrantRow>("ce_access_grants")
        .insert({
          ...data,
          actions: JSON.stringify(data.actions) as unknown as string[]
        })
        .returning("*");
      return normalizeGrant(row);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeApprovalCreateGrant" });
    }
  };

  const listGrants = async (projectId: string): Promise<TCeAccessGrantRow[]> => {
    try {
      const rows = await db.replicaNode()<TCeAccessGrantRow>("ce_access_grants")
        .where({ projectId })
        .orderBy("createdAt", "desc")
        .limit(200);
      return rows.map(normalizeGrant);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeApprovalListGrants" });
    }
  };

  const revokeGrant = async (projectId: string, grantId: string): Promise<boolean> => {
    try {
      const count = await db("ce_access_grants")
        .where({ projectId, id: grantId })
        .whereNull("revokedAt")
        .update({ revokedAt: new Date() });
      return count > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeApprovalRevokeGrant" });
    }
  };

  const expireOpenRequests = async (now = new Date()): Promise<number> => {
    try {
      return await db("ce_approval_requests")
        .where({ status: "open" })
        .whereNotNull("expiresAt")
        .andWhere("expiresAt", "<=", now)
        .update({ status: "expired", updated_at: now });
    } catch (error) {
      throw new DatabaseError({ error, name: "CeApprovalExpireOpenRequests" });
    }
  };

  const cleanupExpiredGrantsAndOrgPrivileges = async (now = new Date()): Promise<{
    expiredGrants: number;
    expiredOrgPrivileges: number;
  }> => {
    try {
      const expiredGrants = await db("ce_access_grants")
        .whereNull("revokedAt")
        .andWhere("expiresAt", "<=", now)
        .update({ revokedAt: now });
      const expiredOrgPrivileges = await db("ce_org_additional_privileges")
        .where({ isTemporary: true })
        .whereNotNull("temporaryAccessEndTime")
        .andWhere("temporaryAccessEndTime", "<=", now)
        .del();
      return { expiredGrants, expiredOrgPrivileges };
    } catch (error) {
      throw new DatabaseError({ error, name: "CeApprovalCleanupExpired" });
    }
  };

  const listOrgAdditionalPrivileges = async (
    orgId: string
  ): Promise<TCeOrgAdditionalPrivilegeRow[]> => {
    try {
      const rows = await db.replicaNode()<TCeOrgAdditionalPrivilegeRow>(
        "ce_org_additional_privileges"
      )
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
    listPolicies,
    findPolicyById,
    createPolicy,
    updatePolicy,
    deletePolicy,
    listRequests,
    findRequestById,
    createRequest,
    updateRequestStatus,
    listReviews,
    createReview,
    createGrant,
    listGrants,
    revokeGrant,
    expireOpenRequests,
    cleanupExpiredGrantsAndOrgPrivileges,
    listOrgAdditionalPrivileges,
    createOrgAdditionalPrivilege,
    deleteOrgAdditionalPrivilege
  };
};
