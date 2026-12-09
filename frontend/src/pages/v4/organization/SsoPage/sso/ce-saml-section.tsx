import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Badge } from "@infisical/cipher/ui/badge";
import { Button } from "@infisical/cipher/ui/button";
import { Field } from "@infisical/cipher/ui/field";
import { Input } from "@infisical/cipher/ui/input";
import { Stack } from "@infisical/cipher/ui/layout";
import { SettingsCard } from "@infisical/cipher/ui/settings-card";

import { apiRequest } from "@app/config/request";
import { OrgPermissionSsoActions, OrgPermissionSubjects } from "@app/context";

import { useOrgPermission } from "../../../access/permissions";
import { failed, saved } from "../../../access/toast";
import { useV4Adapter } from "../../../data/adapters";
import { useV4Session } from "../../../data/session/contract";

export const CeSamlSsoSection = () => {
  const { t } = useTranslation();
  const { organization } = useV4Session();
  const sso = useV4Adapter("sso");
  const { data: orgDetails } = useV4Adapter("org").useOrganization(organization.id);
  const { permission } = useOrgPermission();
  const canEdit = permission.can(OrgPermissionSsoActions.Edit, OrgPermissionSubjects.Sso);
  const canDelete = permission.can(OrgPermissionSsoActions.Delete, OrgPermissionSubjects.Sso);

  const { data: config } = sso.useCeSamlConfig();
  const upsertConfig = sso.useUpsertCeSamlConfig();
  const deleteConfig = sso.useDeleteCeSamlConfig();

  const origin = typeof window !== "undefined" ? window.location.origin : "";
  const orgSlug = orgDetails?.slug ?? "";
  const metadataUrl = orgSlug ? `${origin}/api/v1/ce/sso/saml/metadata/${orgSlug}` : "";
  const acsUrl = orgSlug ? `${origin}/api/v1/ce/sso/saml/acs/${orgSlug}` : "";

  const [isActive, setIsActive] = useState(false);
  const [displayName, setDisplayName] = useState("SAML SSO");
  const [entryPoint, setEntryPoint] = useState("");
  const [issuer, setIssuer] = useState("");
  const [idpIssuer, setIdpIssuer] = useState("");
  const [idpCert, setIdpCert] = useState("");
  const [emailAttribute, setEmailAttribute] = useState("email");
  const [firstNameAttribute, setFirstNameAttribute] = useState("firstName");
  const [lastNameAttribute, setLastNameAttribute] = useState("lastName");
  const [groupsAttribute, setGroupsAttribute] = useState("groups");
  const [allowedEmailDomains, setAllowedEmailDomains] = useState("");
  const [manageGroupMemberships, setManageGroupMemberships] = useState(false);
  const [allowIdpInitiated, setAllowIdpInitiated] = useState(false);
  const [wantAssertionsSigned, setWantAssertionsSigned] = useState(true);
  const [enforceSso, setEnforceSso] = useState(false);
  const [idpMetadataXml, setIdpMetadataXml] = useState("");

  useEffect(() => {
    if (!config) {
      if (metadataUrl && !issuer) setIssuer(metadataUrl);
      return;
    }
    setIsActive(config.isActive);
    setDisplayName(config.displayName);
    setEntryPoint(config.entryPoint);
    setIssuer(config.issuer);
    setIdpIssuer(config.idpIssuer ?? "");
    setIdpCert("");
    setEmailAttribute(config.emailAttribute);
    setFirstNameAttribute(config.firstNameAttribute);
    setLastNameAttribute(config.lastNameAttribute);
    setGroupsAttribute(config.groupsAttribute);
    setAllowedEmailDomains(config.allowedEmailDomains ?? "");
    setManageGroupMemberships(config.manageGroupMemberships);
    setAllowIdpInitiated(config.allowIdpInitiated);
    setWantAssertionsSigned(config.wantAssertionsSigned);
    setEnforceSso(Boolean(config.enforceSso));
  }, [config, metadataUrl, issuer]);

  return (
    <SettingsCard
      title={t("ce.samlSso.title", { defaultValue: "CE SAML 2.0 SSO" })}
      description={t("ce.samlSso.v4Description", {
        defaultValue:
          "Configure SAML 2.0 Service Provider metadata, XML-DSig verification, and attribute mapping."
      })}
      badges={
        config ? (
          <Badge tone={config.isActive ? "ok" : "outline"}>
            {config.isActive
              ? t("ce.samlSso.activeBadge", { defaultValue: "Active (SAML 2.0)" })
              : t("ce.common.inactive", { defaultValue: "Inactive" })}
          </Badge>
        ) : undefined
      }
    >
      <Stack gap={12}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: 12 }}>
          <span>
            {t("ce.samlSso.spMetadataUrlLabel", { defaultValue: "SP Metadata URL:" })}{" "}
            <a href={metadataUrl} target="_blank" rel="noreferrer" style={{ textDecoration: "underline" }}>
              {metadataUrl}
            </a>
          </span>
          <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
            <Button variant="ghost" size="sm" asChild data-testid="ce-saml-download-metadata-btn">
              <a href={metadataUrl} download={`infisical-sp-metadata-${orgSlug || "org"}.xml`}>
                {t("ce.samlSso.downloadMetadataXml", { defaultValue: "Download XML" })}
              </a>
            </Button>
            <Button
              variant="ghost"
              size="sm"
              onClick={async () => {
                await navigator.clipboard?.writeText(metadataUrl);
                saved(
                  t("ce.samlSso.v4SpMetadataUrlCopied", { defaultValue: "SP Metadata URL copied" })
                );
              }}
            >
              {t("ce.common.copy", { defaultValue: "Copy" })}
            </Button>
          </div>
        </div>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: 12 }}>
          <span>
            {t("ce.samlSso.v4AcsUrlText", { url: acsUrl, defaultValue: "ACS URL: {{url}}" })}
          </span>
          <Button
            variant="ghost"
            size="sm"
            onClick={async () => {
              await navigator.clipboard?.writeText(acsUrl);
              saved(t("ce.samlSso.v4AcsUrlCopied", { defaultValue: "ACS URL copied" }));
            }}
          >
            {t("ce.common.copy", { defaultValue: "Copy" })}
          </Button>
        </div>
        <Field label={t("ce.samlSso.v4DisplayNameLabel", { defaultValue: "Display name" })}>
          <Input value={displayName} onChange={(e) => setDisplayName(e.target.value)} />
        </Field>
        <Field
          label={t("ce.samlSso.entryPointLabel", { defaultValue: "IdP SSO URL (Entry Point)" })}
        >
          <Input value={entryPoint} onChange={(e) => setEntryPoint(e.target.value)} />
        </Field>
        <Field label={t("ce.samlSso.issuerLabel", { defaultValue: "SP Entity ID (Issuer)" })}>
          <Input value={issuer} onChange={(e) => setIssuer(e.target.value)} />
        </Field>
        <Field label={t("ce.samlSso.idpIssuerLabel", { defaultValue: "IdP Entity ID (Optional)" })}>
          <Input value={idpIssuer} onChange={(e) => setIdpIssuer(e.target.value)} />
        </Field>
        <Field
          label={
            config?.hasIdpCert
              ? t("ce.samlSso.v4IdpCertStoredLabel", {
                  defaultValue: "IdP X.509 certificate (stored)"
                })
              : t("ce.samlSso.v4IdpCertLabel", {
                  defaultValue: "IdP X.509 certificate (PEM)"
                })
          }
        >
          <textarea
            rows={4}
            style={{ width: "100%", fontFamily: "monospace", fontSize: 12 }}
            value={idpCert}
            onChange={(e) => setIdpCert(e.target.value)}
          />
        </Field>
        {config?.certFingerprint && (
          <div style={{ display: "flex", gap: 8 }}>
            <Badge tone="outline">SHA-256: {config.certFingerprint.slice(0, 29)}...</Badge>
            {config.certNotAfter && (
              <Badge tone="outline">
                {t("ce.samlSso.certExpiresBadge", {
                  date: new Date(config.certNotAfter).toISOString().slice(0, 10),
                  defaultValue: "Expires: {{date}}"
                })}
              </Badge>
            )}
          </div>
        )}
        <Field label={t("ce.samlSso.v4EmailAttributeLabel", { defaultValue: "Email attribute" })}>
          <Input value={emailAttribute} onChange={(e) => setEmailAttribute(e.target.value)} />
        </Field>
        <Field
          label={t("ce.samlSso.v4FirstNameAttributeLabel", {
            defaultValue: "First name attribute"
          })}
        >
          <Input
            value={firstNameAttribute}
            onChange={(e) => setFirstNameAttribute(e.target.value)}
          />
        </Field>
        <Field
          label={t("ce.samlSso.v4LastNameAttributeLabel", {
            defaultValue: "Last name attribute"
          })}
        >
          <Input
            value={lastNameAttribute}
            onChange={(e) => setLastNameAttribute(e.target.value)}
          />
        </Field>
        <Field label={t("ce.samlSso.v4GroupsAttributeLabel", { defaultValue: "Groups attribute" })}>
          <Input value={groupsAttribute} onChange={(e) => setGroupsAttribute(e.target.value)} />
        </Field>
        <Field
          label={t("ce.samlSso.v4AllowedDomainsLabel", {
            defaultValue: "Allowed email domains"
          })}
        >
          <Input
            value={allowedEmailDomains}
            onChange={(e) => setAllowedEmailDomains(e.target.value)}
          />
        </Field>
        <label htmlFor="v4-ce-saml-active" style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <input
            id="v4-ce-saml-active"
            type="checkbox"
            checked={isActive}
            onChange={(e) => setIsActive(e.target.checked)}
          />
          {t("ce.samlSso.enableLabel", { defaultValue: "Enable CE SAML 2.0 SSO" })}
        </label>
        <label htmlFor="v4-ce-saml-sync" style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <input
            id="v4-ce-saml-sync"
            type="checkbox"
            checked={manageGroupMemberships}
            onChange={(e) => setManageGroupMemberships(e.target.checked)}
          />
          {t("ce.samlSso.v4SyncGroupsLabel", { defaultValue: "Sync group memberships" })}
        </label>
        <label htmlFor="v4-ce-saml-idp-init" style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <input
            id="v4-ce-saml-idp-init"
            type="checkbox"
            checked={allowIdpInitiated}
            onChange={(e) => setAllowIdpInitiated(e.target.checked)}
          />
          {t("ce.samlSso.v4AllowIdpInitiatedLabel", {
            defaultValue: "Allow IdP-initiated login"
          })}
        </label>
        <label htmlFor="v4-ce-saml-signed" style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <input
            id="v4-ce-saml-signed"
            type="checkbox"
            checked={wantAssertionsSigned}
            onChange={(e) => setWantAssertionsSigned(e.target.checked)}
          />
          {t("ce.samlSso.v4WantAssertionsSignedLabel", {
            defaultValue: "Require signed assertions"
          })}
        </label>
        <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 13 }}>
          <input
            type="checkbox"
            checked={enforceSso}
            onChange={(e) => setEnforceSso(e.target.checked)}
          />
          {t("ce.sso.enforceSsoLabel", { defaultValue: "Enforce SSO (Lockout-safe)" })}
        </label>
        <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
          <textarea
            rows={2}
            placeholder="<EntityDescriptor entityID=...>"
            value={idpMetadataXml}
            onChange={(e) => setIdpMetadataXml(e.target.value)}
            style={{ width: "100%", fontFamily: "monospace", fontSize: 12, padding: 8 }}
          />
          <div>
            <Button
              variant="outline"
              size="sm"
              disabled={!idpMetadataXml.trim()}
              onClick={async () => {
                try {
                  const { data } = await apiRequest.post<{
                    entryPoint: string;
                    idpIssuer: string;
                    idpCert: string;
                  }>("/api/v1/ce/sso/saml/config/parse-idp-metadata", { xml: idpMetadataXml });
                  setEntryPoint(data.entryPoint);
                  setIdpIssuer(data.idpIssuer);
                  setIdpCert(data.idpCert);
                  setIdpMetadataXml("");
                  saved(
                    t("ce.samlSso.metadataImported", {
                      defaultValue: "IdP Metadata XML imported into form fields."
                    })
                  );
                } catch (err) {
                  failed("Failed to parse SAML IdP Metadata XML", err);
                }
              }}
            >
              {t("ce.samlSso.importMetadataButton", { defaultValue: "Parse & Fill Metadata XML" })}
            </Button>
          </div>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <Button
            disabled={!canEdit}
            onClick={async () => {
              try {
                await upsertConfig.mutateAsync({
                  isActive,
                  displayName,
                  entryPoint,
                  issuer: issuer.trim() || metadataUrl,
                  idpIssuer: idpIssuer.trim() || null,
                  ...(idpCert.trim() ? { idpCert: idpCert.trim() } : {}),
                  emailAttribute,
                  firstNameAttribute,
                  lastNameAttribute,
                  groupsAttribute,
                  allowedEmailDomains: allowedEmailDomains.trim() || null,
                  manageGroupMemberships,
                  allowIdpInitiated,
                  wantAssertionsSigned,
                  enforceSso
                });
                setIdpCert("");
                saved(
                  t("ce.samlSso.v4Saved", {
                    defaultValue: "CE SAML 2.0 SSO configuration saved"
                  })
                );
              } catch (err) {
                failed(
                  t("ce.samlSso.v4SaveFailed", {
                    defaultValue: "Failed to save SAML 2.0 SSO configuration"
                  }),
                  err
                );
              }
            }}
          >
            {t("ce.samlSso.v4SaveButton", { defaultValue: "Save SAML config" })}
          </Button>
          {config && canDelete && (
            <Button
              variant="destructive"
              onClick={async () => {
                try {
                  await deleteConfig.mutateAsync();
                  setIsActive(false);
                  setEntryPoint("");
                  setIdpIssuer("");
                  setIdpCert("");
                  saved(
                    t("ce.samlSso.v4Deleted", {
                      defaultValue: "CE SAML 2.0 SSO configuration deleted"
                    })
                  );
                } catch (err) {
                  failed(
                    t("ce.samlSso.v4DeleteFailed", {
                      defaultValue: "Failed to delete SAML 2.0 SSO configuration"
                    }),
                    err
                  );
                }
              }}
            >
              {t("ce.samlSso.v4DeleteButton", { defaultValue: "Delete SAML config" })}
            </Button>
          )}
        </div>
      </Stack>
    </SettingsCard>
  );
};
