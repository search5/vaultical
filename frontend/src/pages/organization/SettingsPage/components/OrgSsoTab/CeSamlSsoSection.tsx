import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";

import { createNotification } from "@app/components/notifications";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Field,
  FieldLabel,
  Input
} from "@app/components/v3";
import {
  OrgPermissionSsoActions,
  OrgPermissionSubjects,
  useOrganization,
  useOrgPermission
} from "@app/context";
import { apiRequest } from "@app/config/request";
import { getCeErrorMessage } from "@app/hooks/api/accessControlCe";
import {
  useDeleteCeSamlConfig,
  useGetCeSamlConfig,
  useUpsertCeSamlConfig
} from "@app/hooks/api/samlSsoCe";

export const CeSamlSsoSection = () => {
  const { t } = useTranslation();
  const { currentOrg } = useOrganization();
  const { permission } = useOrgPermission();
  const canEdit = permission.can(OrgPermissionSsoActions.Edit, OrgPermissionSubjects.Sso);
  const canDelete = permission.can(OrgPermissionSsoActions.Delete, OrgPermissionSubjects.Sso);

  const { data: config } = useGetCeSamlConfig();
  const { mutateAsync: upsertConfig, isPending: isSaving } = useUpsertCeSamlConfig();
  const { mutateAsync: deleteConfig, isPending: isDeleting } = useDeleteCeSamlConfig();

  const origin = typeof window !== "undefined" ? window.location.origin : "";
  const orgSlug = currentOrg?.slug ?? "";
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
  const [isParsingXml, setIsParsingXml] = useState(false);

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

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await upsertConfig({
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
      createNotification({
        type: "success",
        text: t("ce.samlSso.saved", { defaultValue: "CE SAML 2.0 SSO configuration saved." })
      });
    } catch (err) {
      createNotification({
        type: "error",
        text: getCeErrorMessage(
          err,
          t("ce.samlSso.saveFailed", {
            defaultValue: "Failed to save SAML 2.0 SSO configuration."
          })
        )
      });
    }
  };

  const handleDelete = async () => {
    try {
      await deleteConfig();
      setIsActive(false);
      setEntryPoint("");
      setIdpIssuer("");
      setIdpCert("");
      createNotification({
        type: "success",
        text: t("ce.samlSso.deleted", { defaultValue: "CE SAML 2.0 SSO configuration deleted." })
      });
    } catch (err) {
      createNotification({
        type: "error",
        text: getCeErrorMessage(
          err,
          t("ce.samlSso.deleteFailed", {
            defaultValue: "Failed to delete SAML 2.0 SSO configuration."
          })
        )
      });
    }
  };

  return (
    <Card className="mt-6" data-testid="ce-saml-sso-section">
      <CardHeader>
        <div className="flex items-center justify-between gap-2">
          <div>
            <CardTitle>{t("ce.samlSso.title", { defaultValue: "CE SAML 2.0 SSO" })}</CardTitle>
            <CardDescription>
              {t("ce.samlSso.description", {
                defaultValue:
                  "Configure SAML 2.0 Service Provider metadata, XML-DSig verification, and attribute mapping for this organization."
              })}
            </CardDescription>
          </div>
          {config && (
            <Badge variant={config.isActive ? "success" : "neutral"}>
              {config.isActive
                ? t("ce.samlSso.activeBadge", { defaultValue: "Active (SAML 2.0)" })
                : t("ce.common.inactive", { defaultValue: "Inactive" })}
            </Badge>
          )}
        </div>
      </CardHeader>
      <CardContent>
        <form onSubmit={handleSave} className="space-y-4">
          <div className="space-y-2 rounded-md border border-border bg-container px-3 py-2 text-xs text-muted">
            <div className="flex items-center justify-between gap-2">
              <span>
                {t("ce.samlSso.spMetadataUrlLabel", { defaultValue: "SP Metadata URL:" })}{" "}
                <a
                  href={metadataUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="font-mono text-foreground underline"
                >
                  {metadataUrl}
                </a>
              </span>
              <div className="flex items-center gap-1">
                <a
                  href={metadataUrl}
                  download={`infisical-sp-metadata-${orgSlug || "org"}.xml`}
                  className="rounded border border-border px-2 py-0.5 text-xs hover:bg-mineshaft-700"
                  data-testid="ce-saml-download-metadata-btn"
                >
                  {t("ce.samlSso.downloadMetadataXml", { defaultValue: "Download XML" })}
                </a>
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  onClick={async () => {
                    await navigator.clipboard?.writeText(metadataUrl);
                    createNotification({
                      type: "success",
                      text: t("ce.samlSso.spMetadataUrlCopied", {
                        defaultValue: "SP Metadata URL copied."
                      })
                    });
                  }}
                >
                  {t("ce.common.copy", { defaultValue: "Copy" })}
                </Button>
              </div>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span>
                {t("ce.samlSso.acsUrlHttpPostLabel", { defaultValue: "ACS URL (HTTP-POST):" })}{" "}
                <span className="font-mono text-foreground">{acsUrl}</span>
              </span>
              <Button
                type="button"
                variant="ghost"
                size="xs"
                onClick={async () => {
                  await navigator.clipboard?.writeText(acsUrl);
                  createNotification({
                    type: "success",
                    text: t("ce.samlSso.acsUrlCopied", { defaultValue: "ACS URL copied." })
                  });
                }}
              >
                {t("ce.common.copy", { defaultValue: "Copy" })}
              </Button>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field>
              <FieldLabel htmlFor="ce-saml-display-name">
                {t("ce.samlSso.displayNameLabel", { defaultValue: "Display Name" })}
              </FieldLabel>
              <Input
                id="ce-saml-display-name"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="ce-saml-entry-point">
                {t("ce.samlSso.entryPointLabel", { defaultValue: "IdP SSO URL (Entry Point)" })}
              </FieldLabel>
              <Input
                id="ce-saml-entry-point"
                placeholder="https://idp.example.com/saml/sso"
                value={entryPoint}
                onChange={(e) => setEntryPoint(e.target.value)}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="ce-saml-issuer">
                {t("ce.samlSso.issuerLabel", { defaultValue: "SP Entity ID (Issuer)" })}
              </FieldLabel>
              <Input
                id="ce-saml-issuer"
                value={issuer}
                onChange={(e) => setIssuer(e.target.value)}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="ce-saml-idp-issuer">
                {t("ce.samlSso.idpIssuerLabel", { defaultValue: "IdP Entity ID (Optional)" })}
              </FieldLabel>
              <Input
                id="ce-saml-idp-issuer"
                placeholder="https://idp.example.com/entity"
                value={idpIssuer}
                onChange={(e) => setIdpIssuer(e.target.value)}
              />
            </Field>
          </div>

          <Field>
            <FieldLabel htmlFor="ce-saml-idp-cert">
              {config?.hasIdpCert
                ? t("ce.samlSso.idpCertStoredLabel", {
                    defaultValue:
                      "IdP X.509 Signing Certificate (PEM) (Stored — leave blank to keep existing)"
                  })
                : t("ce.samlSso.idpCertLabel", {
                    defaultValue: "IdP X.509 Signing Certificate (PEM)"
                  })}
            </FieldLabel>
            <textarea
              id="ce-saml-idp-cert"
              rows={4}
              className="w-full rounded-md border border-border bg-container p-2 font-mono text-xs text-foreground"
              placeholder="-----BEGIN CERTIFICATE-----"
              value={idpCert}
              onChange={(e) => setIdpCert(e.target.value)}
            />
            {config?.certFingerprint && (
              <div className="mt-1 flex flex-wrap gap-2 text-xs text-muted">
                <Badge variant="neutral">SHA-256: {config.certFingerprint.slice(0, 29)}...</Badge>
                {config.certNotAfter && (
                  <Badge variant="neutral">
                    {t("ce.samlSso.certExpiresBadge", {
                      date: new Date(config.certNotAfter).toISOString().slice(0, 10),
                      defaultValue: "Expires: {{date}}"
                    })}
                  </Badge>
                )}
              </div>
            )}
          </Field>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-5">
            <Field>
              <FieldLabel htmlFor="ce-saml-email-attr">
                {t("ce.samlSso.emailAttributeLabel", { defaultValue: "Email Attribute" })}
              </FieldLabel>
              <Input
                id="ce-saml-email-attr"
                value={emailAttribute}
                onChange={(e) => setEmailAttribute(e.target.value)}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="ce-saml-fname-attr">
                {t("ce.samlSso.firstNameAttributeLabel", { defaultValue: "First Name Attr" })}
              </FieldLabel>
              <Input
                id="ce-saml-fname-attr"
                value={firstNameAttribute}
                onChange={(e) => setFirstNameAttribute(e.target.value)}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="ce-saml-lname-attr">
                {t("ce.samlSso.lastNameAttributeLabel", { defaultValue: "Last Name Attr" })}
              </FieldLabel>
              <Input
                id="ce-saml-lname-attr"
                value={lastNameAttribute}
                onChange={(e) => setLastNameAttribute(e.target.value)}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="ce-saml-groups-attr">
                {t("ce.samlSso.groupsAttributeLabel", { defaultValue: "Groups Attribute" })}
              </FieldLabel>
              <Input
                id="ce-saml-groups-attr"
                value={groupsAttribute}
                onChange={(e) => setGroupsAttribute(e.target.value)}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="ce-saml-allowed-domains">
                {t("ce.samlSso.allowedDomainsLabel", { defaultValue: "Allowed Domains" })}
              </FieldLabel>
              <Input
                id="ce-saml-allowed-domains"
                placeholder="corp.example.com"
                value={allowedEmailDomains}
                onChange={(e) => setAllowedEmailDomains(e.target.value)}
              />
            </Field>
          </div>

          <div className="flex flex-wrap gap-6 text-sm">
            <label htmlFor="ce-saml-active" className="flex items-center gap-2">
              <input
                id="ce-saml-active"
                type="checkbox"
                checked={isActive}
                onChange={(e) => setIsActive(e.target.checked)}
              />
              {t("ce.samlSso.enableLabel", { defaultValue: "Enable CE SAML 2.0 SSO" })}
            </label>
            <label htmlFor="ce-saml-sync-groups" className="flex items-center gap-2">
              <input
                id="ce-saml-sync-groups"
                type="checkbox"
                checked={manageGroupMemberships}
                onChange={(e) => setManageGroupMemberships(e.target.checked)}
              />
              {t("ce.samlSso.syncGroupsLabel", { defaultValue: "Sync Group Memberships" })}
            </label>
            <label htmlFor="ce-saml-idp-init" className="flex items-center gap-2">
              <input
                id="ce-saml-idp-init"
                type="checkbox"
                checked={allowIdpInitiated}
                onChange={(e) => setAllowIdpInitiated(e.target.checked)}
              />
              {t("ce.samlSso.allowIdpInitiatedLabel", {
                defaultValue: "Allow IdP-Initiated Login"
              })}
            </label>
            <label htmlFor="ce-saml-signed-assertions" className="flex items-center gap-2">
              <input
                id="ce-saml-signed-assertions"
                type="checkbox"
                checked={wantAssertionsSigned}
                onChange={(e) => setWantAssertionsSigned(e.target.checked)}
              />
              {t("ce.samlSso.wantAssertionsSignedLabel", {
                defaultValue: "Require Signed Assertions"
              })}
            </label>
            <label htmlFor="ce-saml-enforce-sso" className="flex items-center gap-2">
              <input
                id="ce-saml-enforce-sso"
                type="checkbox"
                checked={enforceSso}
                onChange={(e) => setEnforceSso(e.target.checked)}
              />
              {t("ce.sso.enforceSsoLabel", { defaultValue: "Enforce SSO (Lockout-safe)" })}
            </label>
          </div>

          <div className="rounded-md border border-border p-3 space-y-2">
            <div className="text-xs font-medium text-muted">
              {t("ce.samlSso.importIdpMetadataTitle", {
                defaultValue: "Import IdP Metadata XML (Auto-fill Entry Point, Issuer & Certificate)"
              })}
            </div>
            <textarea
              rows={3}
              className="w-full rounded-md border border-border bg-container p-2 font-mono text-xs text-foreground"
              placeholder="<EntityDescriptor entityID=...>"
              value={idpMetadataXml}
              onChange={(e) => setIdpMetadataXml(e.target.value)}
            />
            <Button
              type="button"
              size="xs"
              variant="outline"
              isPending={isParsingXml}
              isDisabled={!idpMetadataXml.trim()}
              onClick={async () => {
                setIsParsingXml(true);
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
                  createNotification({
                    type: "success",
                    text: t("ce.samlSso.metadataImported", {
                      defaultValue: "IdP Metadata XML imported into form fields."
                    })
                  });
                } catch (err) {
                  createNotification({
                    type: "error",
                    text: getCeErrorMessage(err, "Failed to parse SAML IdP Metadata XML.")
                  });
                } finally {
                  setIsParsingXml(false);
                }
              }}
            >
              {t("ce.samlSso.importMetadataButton", { defaultValue: "Parse & Fill Metadata XML" })}
            </Button>
          </div>

          <div className="flex items-center gap-2">
            <Button type="submit" isPending={isSaving} isDisabled={!canEdit}>
              {t("ce.samlSso.saveButton", { defaultValue: "Save CE SAML Config" })}
            </Button>
            {config && canDelete && (
              <Button
                type="button"
                variant="danger"
                isPending={isDeleting}
                onClick={handleDelete}
              >
                {t("ce.samlSso.deleteButton", { defaultValue: "Delete SAML Config" })}
              </Button>
            )}
          </div>
        </form>
      </CardContent>
    </Card>
  );
};
