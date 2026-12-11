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
import { TSamlCertificateAlertDALFactory, TSamlCertificateRef } from "./saml-certificate-alert-dal";

export const SAML_CERTIFICATE_RESOURCE_TYPE = "saml.certificate";
export const SAML_CERTIFICATE_EXPIRY_EVENT = "saml.certificate.expiry";

const MIN_ALERT_BEFORE_DAYS = 1;
const MAX_ALERT_BEFORE_DAYS = 90;

const alertBeforeDays = (alertBefore: string): number => parseInt(alertBefore.slice(0, -1), 10);

const SamlCertificateExpiryConditionSchema = z.object({
  alertBefore: z
    .string()
    .regex(/^\d+d$/, "Must be a whole number of days, e.g. '30d'")
    .refine((value) => {
      const days = alertBeforeDays(value);
      return days >= MIN_ALERT_BEFORE_DAYS && days <= MAX_ALERT_BEFORE_DAYS;
    }, `Must be from ${MIN_ALERT_BEFORE_DAYS}d to ${MAX_ALERT_BEFORE_DAYS}d`)
});

const daysUntil = (date: Date): number => Math.ceil((new Date(date).getTime() - Date.now()) / (1000 * 60 * 60 * 24));

const severityFor = (targets: TSamlCertificateRef[]): TAlertSeverity => {
  const minDays = Math.min(...targets.map((target) => daysUntil(target.certNotAfter)));
  if (minDays <= 7) return "critical";
  if (minDays <= 14) return "error";
  return "warning";
};

export type TSamlCertificateAlertProviderDep = {
  samlCertificateAlertDAL: Pick<TSamlCertificateAlertDALFactory, "findExpiringCertificates">;
  orgPermissionService: TOrgPermissionService;
};

export const samlCertificateAlertProviderFactory = ({
  samlCertificateAlertDAL,
  orgPermissionService
}: TSamlCertificateAlertProviderDep): IScheduledAlertProvider<TSamlCertificateRef> => {
  const buildViewUrl = async (alert: TAlertContext): Promise<string> =>
    `${getConfig().SITE_URL}/organizations/${alert.orgId}/settings?selectedTab=security`;

  const findScheduledTargets = async (input: TFindScheduledTargetsInput): Promise<TSamlCertificateRef[]> => {
    const { alertBefore } = SamlCertificateExpiryConditionSchema.parse(input.condition);
    const certificates = await samlCertificateAlertDAL.findExpiringCertificates({
      orgId: input.orgId,
      alertBeforeInterval: `${alertBeforeDays(alertBefore)} days`,
      leadInterval: ALERT_SCAN_LEAD_INTERVAL,
      asOf: input.asOf
    });
    return [...certificates].sort(
      (a, b) => new Date(a.certNotAfter).getTime() - new Date(b.certNotAfter).getTime()
    );
  };

  const buildPayload = (alert: TAlertContext, targets: TSamlCertificateRef[], viewUrl: string): TAlertPayload => {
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
      eventKey: SAML_CERTIFICATE_EXPIRY_EVENT,
      eventLabel: "Expiration",
      webhookType: "com.infisical.saml.certificate.expiration",
      resourceKind: "SAML Certificate",
      resourceOwnerKind: "Organization",
      severity: severityFor(targets),
      summary:
        targets.length === 1
          ? `The SAML signing certificate for "${first.displayName}" expires ${formatUtcDate(first.certNotAfter)}`
          : `${targets.length} SAML signing certificates are about to expire`,
      items: targets.map((target) => ({
        id: target.id,
        title: target.displayName,
        fields: [{ label: "Expires", value: formatUtcDate(target.certNotAfter) }]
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
        message: "SAML certificate alerts apply to the organization's SAML configuration and cannot target one resource"
      });
    }
    if (input.projectId) {
      throw new BadRequestError({
        message: "SAML certificate alerts apply to the whole organization and cannot be scoped to a project"
      });
    }
  };

  const assertPermission = async (input: TAlertPermissionInput): Promise<void> => {
    const permission = await orgPermissionService.getOrgPermission({ actor: input.actor, orgId: input.orgId });

    const actions = (() => {
      if (input.action === AlertPermissionAction.Read) return [OrgPermissionActions.Read];
      if (input.action === AlertPermissionAction.Delete) return [OrgPermissionActions.Edit];
      return [OrgPermissionActions.Edit, OrgPermissionActions.Read];
    })();

    for (const action of actions) {
      permission.assert({ action, subject: OrgPermissionSubjects.Sso });
    }
  };

  return {
    resourceType: SAML_CERTIFICATE_RESOURCE_TYPE,
    events: [
      {
        key: SAML_CERTIFICATE_EXPIRY_EVENT,
        triggerType: AlertTriggerType.Scheduled,
        conditionSchema: SamlCertificateExpiryConditionSchema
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
