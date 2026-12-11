import { z } from "zod";

import {
  OrgPermissionActions,
  OrgPermissionSubjects,
  TOrgPermissionService
} from "@app/domains/platform/organizations/ce/module";
import { getConfig } from "@app/lib/config/env";
import { BadRequestError } from "@app/lib/errors";

import { TAlertPayload, TAlertSeverity } from "../alert-channel-types";
import { formatUtcDate } from "../alert-format-fns";
import {
  ALERT_SCAN_LEAD_INTERVAL,
  AlertPermissionAction,
  AlertTriggerType,
  IScheduledAlertProvider,
  TAlertContext,
  TAlertPermissionInput,
  TFindScheduledTargetsInput
} from "../alert-types";
import { TScimTokenAlertDALFactory, TScimTokenRef } from "./scim-token-alert-dal";

export const SCIM_TOKEN_RESOURCE_TYPE = "scim.token";
export const SCIM_TOKEN_EXPIRY_EVENT = "scim.token.expiry";

const MIN_ALERT_BEFORE_DAYS = 1;
const MAX_ALERT_BEFORE_DAYS = 90;

const alertBeforeDays = (alertBefore: string): number => parseInt(alertBefore.slice(0, -1), 10);

const ScimTokenExpiryConditionSchema = z.object({
  alertBefore: z
    .string()
    .regex(/^\d+d$/, "Must be a whole number of days, e.g. '14d'")
    .refine((value) => {
      const days = alertBeforeDays(value);
      return days >= MIN_ALERT_BEFORE_DAYS && days <= MAX_ALERT_BEFORE_DAYS;
    }, `Must be from ${MIN_ALERT_BEFORE_DAYS}d to ${MAX_ALERT_BEFORE_DAYS}d`)
});

const daysUntil = (date: Date): number => Math.ceil((new Date(date).getTime() - Date.now()) / (1000 * 60 * 60 * 24));

const severityFor = (targets: TScimTokenRef[]): TAlertSeverity => {
  const minDays = Math.min(...targets.map((target) => daysUntil(target.expiresAt)));
  if (minDays <= 3) return "critical";
  if (minDays <= 7) return "error";
  return "warning";
};

const labelFor = (token: TScimTokenRef) => token.description.trim() || token.tokenPrefix;

export type TScimTokenAlertProviderDep = {
  scimTokenAlertDAL: Pick<TScimTokenAlertDALFactory, "findExpiringTokens">;
  orgPermissionService: TOrgPermissionService;
};

export const scimTokenAlertProviderFactory = ({
  scimTokenAlertDAL,
  orgPermissionService
}: TScimTokenAlertProviderDep): IScheduledAlertProvider<TScimTokenRef> => {
  const buildViewUrl = async (alert: TAlertContext): Promise<string> =>
    `${getConfig().SITE_URL}/organizations/${alert.orgId}/settings?selectedTab=security`;

  const findScheduledTargets = async (input: TFindScheduledTargetsInput): Promise<TScimTokenRef[]> => {
    const { alertBefore } = ScimTokenExpiryConditionSchema.parse(input.condition);
    const tokens = await scimTokenAlertDAL.findExpiringTokens({
      orgId: input.orgId,
      alertBeforeInterval: `${alertBeforeDays(alertBefore)} days`,
      leadInterval: ALERT_SCAN_LEAD_INTERVAL,
      asOf: input.asOf
    });
    return [...tokens].sort((a, b) => new Date(a.expiresAt).getTime() - new Date(b.expiresAt).getTime());
  };

  const buildPayload = (alert: TAlertContext, targets: TScimTokenRef[], viewUrl: string): TAlertPayload => {
    const alertBefore = (alert.condition as { alertBefore?: string } | null)?.alertBefore;
    const [first] = targets;

    return {
      alert: {
        id: alert.id,
        name: alert.name,
        orgId: alert.orgId,
        resourceType: alert.resourceType,
        ...(alertBefore ? { condition: alertBefore } : {}),
        viewUrl
      },
      eventKey: SCIM_TOKEN_EXPIRY_EVENT,
      eventLabel: "Expiration",
      webhookType: "com.infisical.scim.token.expiration",
      resourceKind: "SCIM Token",
      resourceOwnerKind: "Organization",
      severity: severityFor(targets),
      summary:
        targets.length === 1
          ? `The SCIM token "${labelFor(first)}" expires ${formatUtcDate(first.expiresAt)}`
          : `${targets.length} SCIM tokens are about to expire`,
      items: targets.map((target) => ({
        id: target.id,
        title: labelFor(target),
        identifier: target.tokenPrefix,
        fields: [{ label: "Expires", value: formatUtcDate(target.expiresAt) }]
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
        message: "SCIM token alerts apply to every SCIM token in the organization and cannot target one token"
      });
    }
    if (input.projectId) {
      throw new BadRequestError({
        message: "SCIM token alerts apply to the whole organization and cannot be scoped to a project"
      });
    }
  };

  const assertPermission = async (input: TAlertPermissionInput): Promise<void> => {
    const permission = await orgPermissionService.getOrgPermission({ actor: input.actor, orgId: input.orgId });

    const actions = (() => {
      if (input.action === AlertPermissionAction.Read) return [OrgPermissionActions.Read];
      if (input.action === AlertPermissionAction.Delete) return [OrgPermissionActions.Delete];
      return [OrgPermissionActions.Create, OrgPermissionActions.Read];
    })();

    for (const action of actions) {
      permission.assert({ action, subject: OrgPermissionSubjects.Scim });
    }
  };

  return {
    resourceType: SCIM_TOKEN_RESOURCE_TYPE,
    events: [
      {
        key: SCIM_TOKEN_EXPIRY_EVENT,
        triggerType: AlertTriggerType.Scheduled,
        conditionSchema: ScimTokenExpiryConditionSchema
      }
    ],
    supportsScopeWideAlerts: true,
    recipientPolicy: { atOrgScope: true },
    findScheduledTargets,
    buildViewUrl,
    buildPayload,
    targetId: (target) => target.id,
    assertPermission,
    assertResourceInScope
  };
};
