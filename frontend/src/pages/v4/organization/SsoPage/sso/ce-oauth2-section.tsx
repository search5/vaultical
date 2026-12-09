import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Badge } from "@infisical/cipher/ui/badge";
import { Button } from "@infisical/cipher/ui/button";
import { Field } from "@infisical/cipher/ui/field";
import { Input } from "@infisical/cipher/ui/input";
import { Stack } from "@infisical/cipher/ui/layout";
import { SettingsCard } from "@infisical/cipher/ui/settings-card";

import { OrgPermissionSsoActions, OrgPermissionSubjects } from "@app/context";
import type {
  TCeOAuth2ConfigurationType,
  TCeOAuth2DiscoveryResult,
  TCeOAuth2ProtocolMode
} from "@app/hooks/api/oauth2SsoCe";

import { useOrgPermission } from "../../../access/permissions";
import { failed, saved } from "../../../access/toast";
import { useV4Adapter } from "../../../data/adapters";

export const CeOAuth2SsoSection = () => {
  const { t } = useTranslation();
  const sso = useV4Adapter("sso");
  const { permission } = useOrgPermission();
  const canEdit = permission.can(OrgPermissionSsoActions.Edit, OrgPermissionSubjects.Sso);
  const canDelete = permission.can(OrgPermissionSsoActions.Delete, OrgPermissionSubjects.Sso);

  const { data: config } = sso.useCeOAuth2Config();
  const upsertConfig = sso.useUpsertCeOAuth2Config();
  const deleteConfig = sso.useDeleteCeOAuth2Config();
  const testDiscovery = sso.useTestCeOAuth2Discovery();

  const [protocolMode, setProtocolMode] = useState<TCeOAuth2ProtocolMode>("oidc");
  const [configurationType, setConfigurationType] =
    useState<TCeOAuth2ConfigurationType>("discovery");
  const [isActive, setIsActive] = useState(false);
  const [displayName, setDisplayName] = useState("SSO");
  const [discoveryUrl, setDiscoveryUrl] = useState("");
  const [issuer, setIssuer] = useState("");
  const [authorizationEndpoint, setAuthorizationEndpoint] = useState("");
  const [tokenEndpoint, setTokenEndpoint] = useState("");
  const [userinfoEndpoint, setUserinfoEndpoint] = useState("");
  const [jwksUri, setJwksUri] = useState("");
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");
  const [clearClientSecret, setClearClientSecret] = useState(false);
  const [scopes, setScopes] = useState("openid email profile");
  const [emailClaim, setEmailClaim] = useState("email");
  const [nameClaim, setNameClaim] = useState("name");
  const [groupsClaim, setGroupsClaim] = useState("groups");
  const [allowedEmailDomains, setAllowedEmailDomains] = useState("");
  const [manageGroupMemberships, setManageGroupMemberships] = useState(false);
  const [usePkce, setUsePkce] = useState(true);
  const [enforceSso, setEnforceSso] = useState(false);
  const [discoveryPreview, setDiscoveryPreview] = useState<TCeOAuth2DiscoveryResult | null>(null);

  useEffect(() => {
    if (!config) return;
    setProtocolMode(config.protocolMode);
    setConfigurationType(config.configurationType);
    setIsActive(config.isActive);
    setDisplayName(config.displayName);
    setDiscoveryUrl(config.discoveryUrl ?? "");
    setIssuer(config.issuer ?? "");
    setAuthorizationEndpoint(config.authorizationEndpoint ?? "");
    setTokenEndpoint(config.tokenEndpoint ?? "");
    setUserinfoEndpoint(config.userinfoEndpoint ?? "");
    setJwksUri(config.jwksUri ?? "");
    setClientId(config.clientId);
    setClientSecret("");
    setClearClientSecret(false);
    setScopes(config.scopes);
    setEmailClaim(config.emailClaim);
    setNameClaim(config.nameClaim);
    setGroupsClaim(config.groupsClaim);
    setAllowedEmailDomains(config.allowedEmailDomains ?? "");
    setManageGroupMemberships(config.manageGroupMemberships);
    setUsePkce(config.usePkce);
    setEnforceSso(Boolean(config.enforceSso));
  }, [config]);

  const callbackUrl =
    typeof window !== "undefined"
      ? `${window.location.origin}/api/v1/ce/sso/oauth2/callback`
      : "/api/v1/ce/sso/oauth2/callback";

  return (
    <SettingsCard
      title={t("ce.oauth2Sso.title", { defaultValue: "CE OAuth 2.0 / OIDC SSO" })}
      description={t("ce.oauth2Sso.v4Description", {
        defaultValue:
          "Configure OpenID Connect or pure OAuth 2.0 UserInfo SSO for this organization."
      })}
      badges={
        config ? (
          <Badge tone={config.isActive ? "ok" : "outline"}>
            {config.isActive
              ? t("ce.oauth2Sso.activeBadge", {
                  mode: config.protocolMode.toUpperCase(),
                  defaultValue: "Active ({{mode}})"
                })
              : t("ce.common.inactive", { defaultValue: "Inactive" })}
          </Badge>
        ) : undefined
      }
    >
      <Stack gap={12}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, fontSize: 12 }}>
          <span>
            {t("ce.oauth2Sso.v4CallbackUrlText", {
              url: callbackUrl,
              defaultValue: "Callback URL: {{url}}"
            })}
          </span>
          <Button
            variant="ghost"
            size="sm"
            onClick={async () => {
              await navigator.clipboard?.writeText(callbackUrl);
              saved(t("ce.oauth2Sso.v4CallbackUrlCopied", { defaultValue: "Callback URL copied" }));
            }}
          >
            {t("ce.common.copy", { defaultValue: "Copy" })}
          </Button>
        </div>
        <Field label={t("ce.oauth2Sso.v4ProtocolModeLabel", { defaultValue: "Protocol mode" })}>
          <select
            value={protocolMode}
            onChange={(e) => {
              const next = e.target.value as TCeOAuth2ProtocolMode;
              setProtocolMode(next);
              if (next === "oauth2") setConfigurationType("custom");
            }}
          >
            <option value="oidc">
              {t("ce.oauth2Sso.protocolOidc", { defaultValue: "OIDC (OpenID Connect)" })}
            </option>
            <option value="oauth2">
              {t("ce.oauth2Sso.protocolOauth2", { defaultValue: "Pure OAuth 2.0 (UserInfo)" })}
            </option>
          </select>
        </Field>
        {protocolMode === "oidc" && (
          <Field
            label={t("ce.oauth2Sso.v4ConfigTypeLabel", { defaultValue: "Configuration type" })}
          >
            <select
              value={configurationType}
              onChange={(e) =>
                setConfigurationType(e.target.value as TCeOAuth2ConfigurationType)
              }
            >
              <option value="discovery">
                {t("ce.oauth2Sso.configTypeDiscovery", { defaultValue: "Discovery URL" })}
              </option>
              <option value="custom">
                {t("ce.oauth2Sso.configTypeCustom", { defaultValue: "Custom Endpoints" })}
              </option>
            </select>
          </Field>
        )}
        <Field label={t("ce.oauth2Sso.v4DisplayNameLabel", { defaultValue: "Display name" })}>
          <Input value={displayName} onChange={(e) => setDisplayName(e.target.value)} />
        </Field>
        {protocolMode === "oidc" && configurationType === "discovery" ? (
          <>
            <Field
              label={t("ce.oauth2Sso.discoveryUrlLabel", { defaultValue: "OIDC Discovery URL" })}
            >
              <Input value={discoveryUrl} onChange={(e) => setDiscoveryUrl(e.target.value)} />
            </Field>
            <Button
              variant="outline"
              size="sm"
              onClick={async () => {
                if (!discoveryUrl.trim()) return;
                try {
                  const res = await testDiscovery.mutateAsync({
                    discoveryUrl: discoveryUrl.trim()
                  });
                  setDiscoveryPreview(res);
                  saved(
                    t("ce.oauth2Sso.v4DiscoverySucceeded", {
                      issuer: res.issuer,
                      defaultValue: "Discovery succeeded for {{issuer}}"
                    })
                  );
                } catch (err) {
                  failed(
                    t("ce.oauth2Sso.v4DiscoveryFailed", {
                      defaultValue: "OIDC discovery test failed"
                    }),
                    err
                  );
                }
              }}
            >
              {t("ce.oauth2Sso.v4TestDiscoveryButton", { defaultValue: "Test discovery" })}
            </Button>
          </>
        ) : (
          <>
            {protocolMode === "oidc" && (
              <Field label={t("ce.oauth2Sso.issuerLabel", { defaultValue: "Issuer" })}>
                <Input value={issuer} onChange={(e) => setIssuer(e.target.value)} />
              </Field>
            )}
            <Field
              label={t("ce.oauth2Sso.v4AuthEndpointLabel", {
                defaultValue: "Authorization endpoint"
              })}
            >
              <Input
                value={authorizationEndpoint}
                onChange={(e) => setAuthorizationEndpoint(e.target.value)}
              />
            </Field>
            <Field label={t("ce.oauth2Sso.v4TokenEndpointLabel", { defaultValue: "Token endpoint" })}>
              <Input value={tokenEndpoint} onChange={(e) => setTokenEndpoint(e.target.value)} />
            </Field>
            <Field
              label={t("ce.oauth2Sso.v4UserinfoEndpointLabel", {
                defaultValue: "UserInfo endpoint"
              })}
            >
              <Input
                value={userinfoEndpoint}
                onChange={(e) => setUserinfoEndpoint(e.target.value)}
              />
            </Field>
            {protocolMode === "oidc" && (
              <Field label={t("ce.oauth2Sso.jwksUriLabel", { defaultValue: "JWKS URI" })}>
                <Input value={jwksUri} onChange={(e) => setJwksUri(e.target.value)} />
              </Field>
            )}
          </>
        )}
        {discoveryPreview && (
          <div style={{ fontSize: 12 }}>
            {t("ce.oauth2Sso.v4DiscoveryPreview", {
              issuer: discoveryPreview.issuer,
              jwksUri: discoveryPreview.jwksUri,
              defaultValue: "Issuer: {{issuer}} | JWKS: {{jwksUri}}"
            })}
          </div>
        )}
        <Field label={t("ce.oauth2Sso.clientIdLabel", { defaultValue: "Client ID" })}>
          <Input value={clientId} onChange={(e) => setClientId(e.target.value)} />
        </Field>
        <Field
          label={
            config?.hasClientSecret
              ? t("ce.oauth2Sso.v4ClientSecretStoredLabel", {
                  defaultValue: "Client secret (stored)"
                })
              : t("ce.oauth2Sso.v4ClientSecretLabel", { defaultValue: "Client secret" })
          }
        >
          <Input
            type="password"
            value={clientSecret}
            disabled={clearClientSecret}
            onChange={(e) => setClientSecret(e.target.value)}
          />
        </Field>
        {config?.hasClientSecret && (
          <label
            htmlFor="v4-ce-oauth2-clear-secret"
            style={{ display: "flex", gap: 8, alignItems: "center", fontSize: 12 }}
          >
            <input
              id="v4-ce-oauth2-clear-secret"
              type="checkbox"
              checked={clearClientSecret}
              onChange={(e) => {
                setClearClientSecret(e.target.checked);
                if (e.target.checked) setClientSecret("");
              }}
            />
            {t("ce.oauth2Sso.clearStoredSecretLabel", {
              defaultValue: "Clear stored secret (switch to Public PKCE)"
            })}
          </label>
        )}
        <Field label={t("ce.oauth2Sso.scopesLabel", { defaultValue: "Scopes" })}>
          <Input value={scopes} onChange={(e) => setScopes(e.target.value)} />
        </Field>
        <Field label={t("ce.oauth2Sso.v4EmailClaimLabel", { defaultValue: "Email claim" })}>
          <Input value={emailClaim} onChange={(e) => setEmailClaim(e.target.value)} />
        </Field>
        <Field label={t("ce.oauth2Sso.v4NameClaimLabel", { defaultValue: "Name claim" })}>
          <Input value={nameClaim} onChange={(e) => setNameClaim(e.target.value)} />
        </Field>
        <Field label={t("ce.oauth2Sso.v4GroupsClaimLabel", { defaultValue: "Groups claim" })}>
          <Input value={groupsClaim} onChange={(e) => setGroupsClaim(e.target.value)} />
        </Field>
        <Field
          label={t("ce.oauth2Sso.v4AllowedDomainsLabel", {
            defaultValue: "Allowed email domains"
          })}
        >
          <Input
            value={allowedEmailDomains}
            onChange={(e) => setAllowedEmailDomains(e.target.value)}
          />
        </Field>
        <label htmlFor="v4-ce-oauth2-active" style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <input
            id="v4-ce-oauth2-active"
            type="checkbox"
            checked={isActive}
            onChange={(e) => setIsActive(e.target.checked)}
          />
          {t("ce.oauth2Sso.enableLabel", { defaultValue: "Enable CE OAuth 2.0 / OIDC SSO" })}
        </label>
        <label htmlFor="v4-ce-oauth2-pkce" style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <input
            id="v4-ce-oauth2-pkce"
            type="checkbox"
            checked={usePkce}
            onChange={(e) => setUsePkce(e.target.checked)}
          />
          {t("ce.oauth2Sso.usePkceLabel", { defaultValue: "Use PKCE (S256)" })}
        </label>
        <label htmlFor="v4-ce-oauth2-sync" style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <input
            id="v4-ce-oauth2-sync"
            type="checkbox"
            checked={manageGroupMemberships}
            onChange={(e) => setManageGroupMemberships(e.target.checked)}
          />
          {t("ce.oauth2Sso.v4SyncGroupsLabel", { defaultValue: "Sync group memberships" })}
        </label>
        <label htmlFor="v4-ce-oauth2-enforce" style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <input
            id="v4-ce-oauth2-enforce"
            type="checkbox"
            checked={enforceSso}
            onChange={(e) => setEnforceSso(e.target.checked)}
          />
          {t("ce.sso.enforceSsoLabel", { defaultValue: "Enforce SSO (Lockout-safe)" })}
        </label>
        <div style={{ display: "flex", gap: 8 }}>
          <Button
            disabled={!canEdit}
            onClick={async () => {
              try {
                let secretPatch: { clientSecret?: string | null } = {};
                if (clearClientSecret) {
                  secretPatch = { clientSecret: null };
                } else if (clientSecret.trim()) {
                  secretPatch = { clientSecret: clientSecret.trim() };
                }
                await upsertConfig.mutateAsync({
                  protocolMode,
                  configurationType: protocolMode === "oauth2" ? "custom" : configurationType,
                  isActive,
                  displayName,
                  discoveryUrl: discoveryUrl.trim() || null,
                  issuer: issuer.trim() || null,
                  authorizationEndpoint: authorizationEndpoint.trim() || null,
                  tokenEndpoint: tokenEndpoint.trim() || null,
                  userinfoEndpoint: userinfoEndpoint.trim() || null,
                  jwksUri: jwksUri.trim() || null,
                  clientId,
                  ...secretPatch,
                  scopes,
                  emailClaim,
                  nameClaim,
                  groupsClaim,
                  allowedEmailDomains: allowedEmailDomains.trim() || null,
                  manageGroupMemberships,
                  usePkce,
                  enforceSso
                });
                setClientSecret("");
                saved(
                  t("ce.oauth2Sso.v4Saved", {
                    defaultValue: "CE OAuth 2.0 / OIDC SSO configuration saved"
                  })
                );
              } catch (err) {
                failed(
                  t("ce.oauth2Sso.v4SaveFailed", {
                    defaultValue: "Failed to save OAuth 2.0 / OIDC configuration"
                  }),
                  err
                );
              }
            }}
          >
            {t("ce.oauth2Sso.v4SaveButton", { defaultValue: "Save config" })}
          </Button>
          {config && canDelete && (
            <Button
              variant="destructive"
              onClick={async () => {
                try {
                  await deleteConfig.mutateAsync();
                  setIsActive(false);
                  setClientId("");
                  setClientSecret("");
                  setDiscoveryUrl("");
                  setDiscoveryPreview(null);
                  saved(
                    t("ce.oauth2Sso.v4Deleted", {
                      defaultValue: "CE OAuth 2.0 / OIDC SSO configuration deleted"
                    })
                  );
                } catch (err) {
                  failed(
                    t("ce.oauth2Sso.v4DeleteFailed", {
                      defaultValue: "Failed to delete OAuth 2.0 / OIDC configuration"
                    }),
                    err
                  );
                }
              }}
            >
              {t("ce.oauth2Sso.v4DeleteButton", { defaultValue: "Delete config" })}
            </Button>
          )}
        </div>
      </Stack>
    </SettingsCard>
  );
};
