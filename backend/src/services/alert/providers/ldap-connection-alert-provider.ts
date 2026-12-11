import { z } from "zod";

import {
  OrgPermissionActions,
  OrgPermissionSubjects,
  TOrgPermissionService
} from "@app/domains/platform/organizations/ce/module";
import { getConfig } from "@app/lib/config/env";
import { BadRequestError } from "@app/lib/errors";

import { TLdapSsoCeDALFactory } from "../../ldap-sso-ce/ldap-sso-ce-dal";
import {
  LDAP_CONNECTION_HEALTH_FAILED_EVENT,
  LDAP_CONNECTION_RESOURCE_TYPE
} from "../../ldap-sso-ce/ldap-sso-ce-health";
import { TAlertPayload } from "../alert-channel-types";
import {
  AlertPermissionAction,
  AlertTriggerType,
  IEventAlertProvider,
  TAlertContext,
  TAlertPermissionInput,
  TFindEventTargetsInput
} from "../alert-types";

const HealthFailedConditionSchema = z.object({}).nullish();
const HealthFailedPayloadSchema = z.object({ error: z.string().nullish() });

export type TLdapConnectionTarget = { id: string; url: string; error: string | null };

export type TLdapConnectionAlertProviderDep = {
  ldapSsoCeDAL: Pick<TLdapSsoCeDALFactory, "findByOrgId">;
  orgPermissionService: Pick<TOrgPermissionService, "getOrgPermission">;
};

export const ldapConnectionAlertProviderFactory = ({
  ldapSsoCeDAL,
  orgPermissionService
}: TLdapConnectionAlertProviderDep): IEventAlertProvider<TLdapConnectionTarget> => {
  const findEventTargets = async (input: TFindEventTargetsInput): Promise<TLdapConnectionTarget[]> => {
    if (input.eventType !== LDAP_CONNECTION_HEALTH_FAILED_EVENT) return [];
    const config = await ldapSsoCeDAL.findByOrgId(input.orgId);
    if (!config || !input.targetIds.includes(config.id)) return [];
    const payload = HealthFailedPayloadSchema.safeParse(input.payload);
    return [{ id: config.id, url: config.url, error: payload.success ? (payload.data.error ?? null) : null }];
  };

  const buildViewUrl = async (alert: TAlertContext): Promise<string> =>
    `${getConfig().SITE_URL}/organizations/${alert.orgId}/settings?selectedTab=security`;

  const buildPayload = (alert: TAlertContext, targets: TLdapConnectionTarget[], viewUrl: string): TAlertPayload => {
    const [first] = targets;
    return {
      alert: {
        id: alert.id,
        name: alert.name,
        orgId: alert.orgId,
        resourceType: alert.resourceType,
        viewUrl
      },
      eventKey: LDAP_CONNECTION_HEALTH_FAILED_EVENT,
      eventLabel: "Connection failed",
      webhookType: "com.infisical.ldap.connection.health-failed",
      resourceKind: "LDAP Directory",
      resourceOwnerKind: "Organization",
      severity: "critical",
      summary: first
        ? `Infisical can no longer reach the LDAP directory at ${first.url}`
        : "Infisical can no longer reach the LDAP directory",
      items: targets.map((target) => ({
        id: target.id,
        title: target.url,
        fields: [{ label: "Error", value: target.error ?? "Unknown" }]
      }))
    };
  };

  const assertResourceInScope = async (input: {
    orgId: string;
    projectId?: string | null;
    resourceId?: string | null;
  }): Promise<void> => {
    if (input.resourceId) {
      throw new BadRequestError({
        message: "LDAP connection alerts apply to the organization's LDAP directory and cannot target one resource"
      });
    }
    if (input.projectId) {
      throw new BadRequestError({
        message: "LDAP connection alerts apply to the whole organization and cannot be scoped to a project"
      });
    }
  };

  const assertPermission = async (input: TAlertPermissionInput): Promise<void> => {
    const permission = await orgPermissionService.getOrgPermission({ actor: input.actor, orgId: input.orgId });
    const action = input.action === AlertPermissionAction.Read ? OrgPermissionActions.Read : OrgPermissionActions.Edit;
    permission.assert({ action, subject: OrgPermissionSubjects.Sso });
    if (input.action !== AlertPermissionAction.Read) {
      permission.assert({ action: OrgPermissionActions.Read, subject: OrgPermissionSubjects.Sso });
    }
  };

  return {
    resourceType: LDAP_CONNECTION_RESOURCE_TYPE,
    events: [
      {
        key: LDAP_CONNECTION_HEALTH_FAILED_EVENT,
        triggerType: AlertTriggerType.Event,
        conditionSchema: HealthFailedConditionSchema
      }
    ],
    supportsScopeWideAlerts: true,
    recipientPolicy: { atOrgScope: true },
    findEventTargets,
    buildViewUrl,
    buildPayload,
    targetId: (target) => target.id,
    assertPermission,
    assertResourceInScope
  };
};
