import { TActorContext } from "@app/domains/lib/actor-context";
import {
  OrgPermissionActions,
  OrgPermissionSubjects,
  TOrgPermissionService
} from "@app/domains/platform/organizations/ce/module";
import { BadRequestError, NotFoundError } from "@app/lib/errors";
import { ms } from "@app/lib/ms";

import { TOrgAdditionalPrivilegeCeDALFactory } from "./org-additional-privilege-ce-dal";

type TOrgAdditionalPrivilegeCeServiceDeps = {
  orgAdditionalPrivilegeCeDAL: TOrgAdditionalPrivilegeCeDALFactory;
  orgPermissionService: Pick<TOrgPermissionService, "getOrgPermission">;
};

export type TOrgAdditionalPrivilegeCeServiceFactory = ReturnType<typeof orgAdditionalPrivilegeCeServiceFactory>;

export const orgAdditionalPrivilegeCeServiceFactory = ({
  orgAdditionalPrivilegeCeDAL,
  orgPermissionService
}: TOrgAdditionalPrivilegeCeServiceDeps) => {
  const listOrgAdditionalPrivileges = async (actor: TActorContext) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    permission.assert({ action: OrgPermissionActions.Read, subject: OrgPermissionSubjects.Member });
    return orgAdditionalPrivilegeCeDAL.listOrgAdditionalPrivileges(actor.org.id);
  };

  const createOrgAdditionalPrivilege = async (
    actor: TActorContext,
    input: {
      actorType: "user" | "identity";
      actorId: string;
      slug: string;
      permissions: unknown[];
      isTemporary?: boolean;
      temporaryRange?: string | null;
    }
  ) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    permission.assert({ action: OrgPermissionActions.Edit, subject: OrgPermissionSubjects.Member });
    let endTime: Date | null = null;
    if (input.isTemporary && input.temporaryRange) {
      const durationMs = ms(input.temporaryRange);
      if (!durationMs || durationMs <= 0) {
        throw new BadRequestError({ message: "Invalid temporaryRange format (e.g. '1h', '7d')." });
      }
      endTime = new Date(Date.now() + durationMs);
    }
    return orgAdditionalPrivilegeCeDAL.createOrgAdditionalPrivilege({
      orgId: actor.org.id,
      actorType: input.actorType,
      actorId: input.actorId,
      slug: input.slug.trim(),
      permissions: input.permissions,
      isTemporary: Boolean(input.isTemporary),
      temporaryRange: input.isTemporary ? (input.temporaryRange ?? null) : null,
      temporaryAccessEndTime: endTime
    });
  };

  const deleteOrgAdditionalPrivilege = async (actor: TActorContext, id: string) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    permission.assert({ action: OrgPermissionActions.Edit, subject: OrgPermissionSubjects.Member });
    const deleted = await orgAdditionalPrivilegeCeDAL.deleteOrgAdditionalPrivilege(actor.org.id, id);
    if (!deleted) {
      throw new NotFoundError({ message: `Organization additional privilege '${id}' not found.` });
    }
    return { deleted: true };
  };

  const runExpirySweep = async () => orgAdditionalPrivilegeCeDAL.cleanupExpired();

  return {
    listOrgAdditionalPrivileges,
    createOrgAdditionalPrivilege,
    deleteOrgAdditionalPrivilege,
    runExpirySweep
  };
};
