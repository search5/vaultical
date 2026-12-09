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
  useOrgPermission
} from "@app/context";
import { getCeErrorMessage } from "@app/hooks/api/accessControlCe";
import {
  TCeOAuth2ConfigurationType,
  TCeOAuth2DiscoveryResult,
  TCeOAuth2ProtocolMode,
  useDeleteCeOAuth2Config,
  useGetCeOAuth2Config,
  useTestCeOAuth2Discovery,
  useUpsertCeOAuth2Config
} from "@app/hooks/api/oauth2SsoCe";

export const CeOAuth2SsoSection = () => {
  const { t } = useTranslation();
  const { permission } = useOrgPermission();
  const canEdit = permission.can(OrgPermissionSsoActions.Edit, OrgPermissionSubjects.Sso);
  const canDelete = permission.can(OrgPermissionSsoActions.Delete, OrgPermissionSubjects.Sso);

  const { data: config } = useGetCeOAuth2Config();
  const { mutateAsync: upsertConfig, isPending: isSaving } = useUpsertCeOAuth2Config();
  const { mutateAsync: deleteConfig, isPending: isDeleting } = useDeleteCeOAuth2Config();
  const { mutateAsync: testDiscovery, isPending: isTesting } = useTestCeOAuth2Discovery();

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

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      let secretPatch: { clientSecret?: string | null } = {};
      if (clearClientSecret) {
        secretPatch = { clientSecret: null };
      } else if (clientSecret.trim()) {
        secretPatch = { clientSecret: clientSecret.trim() };
      }
      await upsertConfig({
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
      createNotification({
        type: "success",
        text: t("ce.oauth2Sso.saved", { defaultValue: "CE OAuth 2.0 / OIDC SSO configuration saved." })
      });
    } catch (err) {
      createNotification({
        type: "error",
        text: getCeErrorMessage(
          err,
          t("ce.oauth2Sso.saveFailed", {
            defaultValue: "Failed to save OAuth 2.0 / OIDC SSO configuration."
          })
        )
      });
    }
  };

  const handleDelete = async () => {
    try {
      await deleteConfig();
      setIsActive(false);
      setClientId("");
      setClientSecret("");
      setDiscoveryUrl("");
      setDiscoveryPreview(null);
      createNotification({
        type: "success",
        text: t("ce.oauth2Sso.deleted", {
          defaultValue: "CE OAuth 2.0 / OIDC SSO configuration deleted."
        })
      });
    } catch (err) {
      createNotification({
        type: "error",
        text: getCeErrorMessage(
          err,
          t("ce.oauth2Sso.deleteFailed", {
            defaultValue: "Failed to delete OAuth 2.0 / OIDC SSO configuration."
          })
        )
      });
    }
  };

  const handleTestDiscovery = async () => {
    if (!discoveryUrl.trim()) return;
    try {
      const res = await testDiscovery({ discoveryUrl: discoveryUrl.trim() });
      setDiscoveryPreview(res);
      createNotification({
        type: "success",
        text: t("ce.oauth2Sso.discoverySucceeded", {
          issuer: res.issuer,
          defaultValue: "Discovery succeeded for {{issuer}}."
        })
      });
    } catch (err) {
      createNotification({
        type: "error",
        text: getCeErrorMessage(
          err,
          t("ce.oauth2Sso.discoveryFailed", { defaultValue: "OIDC discovery test failed." })
        )
      });
    }
  };

  return (
    <Card className="mt-6" data-testid="ce-oauth2-sso-section">
      <CardHeader>
        <div className="flex items-center justify-between gap-2">
          <div>
            <CardTitle>
              {t("ce.oauth2Sso.title", { defaultValue: "CE OAuth 2.0 / OIDC SSO" })}
            </CardTitle>
            <CardDescription>
              {t("ce.oauth2Sso.description", {
                defaultValue:
                  "Configure OpenID Connect (Discovery or Custom JWKS) or pure OAuth 2.0 (UserInfo) SSO for this organization."
              })}
            </CardDescription>
          </div>
          {config && (
            <Badge variant={config.isActive ? "success" : "neutral"}>
              {config.isActive
                ? t("ce.oauth2Sso.activeBadge", {
                    mode: config.protocolMode.toUpperCase(),
                    defaultValue: "Active ({{mode}})"
                  })
                : t("ce.common.inactive", { defaultValue: "Inactive" })}
            </Badge>
          )}
        </div>
      </CardHeader>
      <CardContent>
        <form onSubmit={handleSave} className="space-y-4">
          <div className="flex items-center justify-between gap-2 rounded-md border border-border bg-container px-3 py-2 text-xs text-muted">
            <span>
              {t("ce.oauth2Sso.callbackUrlLabel", { defaultValue: "Callback URL:" })}{" "}
              <span className="font-mono text-foreground">{callbackUrl}</span>
            </span>
            <Button
              type="button"
              variant="ghost"
              size="xs"
              onClick={async () => {
                await navigator.clipboard?.writeText(callbackUrl);
                createNotification({
                  type: "success",
                  text: t("ce.oauth2Sso.callbackUrlCopied", {
                    defaultValue: "Callback URL copied."
                  })
                });
              }}
            >
              {t("ce.common.copy", { defaultValue: "Copy" })}
            </Button>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <Field>
              <FieldLabel htmlFor="ce-oauth2-protocol">
                {t("ce.oauth2Sso.protocolModeLabel", { defaultValue: "Protocol Mode" })}
              </FieldLabel>
              <select
                id="ce-oauth2-protocol"
                className="h-9 w-full rounded-md border border-border bg-container px-2 text-sm text-foreground"
                value={protocolMode}
                onChange={(e) => {
                  const next = e.target.value as TCeOAuth2ProtocolMode;
                  setProtocolMode(next);
                  if (next === "oauth2") {
                    setConfigurationType("custom");
                  }
                }}
              >
                <option value="oidc">
                  {t("ce.oauth2Sso.protocolOidc", { defaultValue: "OIDC (OpenID Connect)" })}
                </option>
                <option value="oauth2">
                  {t("ce.oauth2Sso.protocolOauth2", {
                    defaultValue: "Pure OAuth 2.0 (UserInfo)"
                  })}
                </option>
              </select>
            </Field>

            {protocolMode === "oidc" && (
              <Field>
                <FieldLabel htmlFor="ce-oauth2-config-type">
                  {t("ce.oauth2Sso.configTypeLabel", { defaultValue: "Configuration Type" })}
                </FieldLabel>
                <select
                  id="ce-oauth2-config-type"
                  className="h-9 w-full rounded-md border border-border bg-container px-2 text-sm text-foreground"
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

            <Field>
              <FieldLabel htmlFor="ce-oauth2-display-name">
                {t("ce.oauth2Sso.displayNameLabel", { defaultValue: "Display Name" })}
              </FieldLabel>
              <Input
                id="ce-oauth2-display-name"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder={t("ce.oauth2Sso.displayNamePlaceholder", {
                  defaultValue: "Corporate SSO"
                })}
              />
            </Field>
          </div>

          {protocolMode === "oidc" && configurationType === "discovery" ? (
            <div className="flex flex-wrap items-end gap-2">
              <div className="min-w-[320px] flex-1">
                <Field>
                  <FieldLabel htmlFor="ce-oauth2-discovery-url">
                    {t("ce.oauth2Sso.discoveryUrlLabel", { defaultValue: "OIDC Discovery URL" })}
                  </FieldLabel>
                  <Input
                    id="ce-oauth2-discovery-url"
                    placeholder="https://idp.example.com/.well-known/openid-configuration"
                    value={discoveryUrl}
                    onChange={(e) => setDiscoveryUrl(e.target.value)}
                  />
                </Field>
              </div>
              <Button
                type="button"
                variant="outline"
                isPending={isTesting}
                onClick={handleTestDiscovery}
              >
                {t("ce.oauth2Sso.testDiscoveryButton", { defaultValue: "Test Discovery" })}
              </Button>
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {protocolMode === "oidc" && (
                <Field>
                  <FieldLabel htmlFor="ce-oauth2-issuer">
                    {t("ce.oauth2Sso.issuerLabel", { defaultValue: "Issuer" })}
                  </FieldLabel>
                  <Input
                    id="ce-oauth2-issuer"
                    placeholder="https://idp.example.com"
                    value={issuer}
                    onChange={(e) => setIssuer(e.target.value)}
                  />
                </Field>
              )}
              <Field>
                <FieldLabel htmlFor="ce-oauth2-auth-endpoint">
                  {t("ce.oauth2Sso.authEndpointLabel", { defaultValue: "Authorization Endpoint" })}
                </FieldLabel>
                <Input
                  id="ce-oauth2-auth-endpoint"
                  placeholder="https://idp.example.com/authorize"
                  value={authorizationEndpoint}
                  onChange={(e) => setAuthorizationEndpoint(e.target.value)}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="ce-oauth2-token-endpoint">
                  {t("ce.oauth2Sso.tokenEndpointLabel", { defaultValue: "Token Endpoint" })}
                </FieldLabel>
                <Input
                  id="ce-oauth2-token-endpoint"
                  placeholder="https://idp.example.com/token"
                  value={tokenEndpoint}
                  onChange={(e) => setTokenEndpoint(e.target.value)}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="ce-oauth2-userinfo-endpoint">
                  {t("ce.oauth2Sso.userinfoEndpointLabel", { defaultValue: "UserInfo Endpoint" })}
                </FieldLabel>
                <Input
                  id="ce-oauth2-userinfo-endpoint"
                  placeholder="https://idp.example.com/userinfo"
                  value={userinfoEndpoint}
                  onChange={(e) => setUserinfoEndpoint(e.target.value)}
                />
              </Field>
              {protocolMode === "oidc" && (
                <Field>
                  <FieldLabel htmlFor="ce-oauth2-jwks-uri">
                    {t("ce.oauth2Sso.jwksUriLabel", { defaultValue: "JWKS URI" })}
                  </FieldLabel>
                  <Input
                    id="ce-oauth2-jwks-uri"
                    placeholder="https://idp.example.com/.well-known/jwks.json"
                    value={jwksUri}
                    onChange={(e) => setJwksUri(e.target.value)}
                  />
                </Field>
              )}
            </div>
          )}

          {discoveryPreview && (
            <div
              className="rounded-md border border-border bg-container p-3 text-xs"
              data-testid="ce-oauth2-discovery-preview"
            >
              <div>
                {t("ce.oauth2Sso.previewIssuer", {
                  issuer: discoveryPreview.issuer,
                  defaultValue: "Issuer: {{issuer}}"
                })}
              </div>
              <div>
                {t("ce.oauth2Sso.previewAuthorization", {
                  url: discoveryPreview.authorizationEndpoint,
                  defaultValue: "Authorization: {{url}}"
                })}
              </div>
              <div>
                {t("ce.oauth2Sso.previewToken", {
                  url: discoveryPreview.tokenEndpoint,
                  defaultValue: "Token: {{url}}"
                })}
              </div>
              <div>
                {t("ce.oauth2Sso.previewJwks", {
                  url: discoveryPreview.jwksUri,
                  defaultValue: "JWKS: {{url}}"
                })}
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <Field>
              <FieldLabel htmlFor="ce-oauth2-client-id">
                {t("ce.oauth2Sso.clientIdLabel", { defaultValue: "Client ID" })}
              </FieldLabel>
              <Input
                id="ce-oauth2-client-id"
                value={clientId}
                onChange={(e) => setClientId(e.target.value)}
                placeholder="infisical-client"
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="ce-oauth2-client-secret">
                {config?.hasClientSecret
                  ? t("ce.oauth2Sso.clientSecretStoredLabel", {
                      defaultValue: "Client Secret (Stored)"
                    })
                  : t("ce.oauth2Sso.clientSecretOptionalLabel", {
                      defaultValue: "Client Secret (Optional for PKCE)"
                    })}
              </FieldLabel>
              <Input
                id="ce-oauth2-client-secret"
                type="password"
                value={clientSecret}
                disabled={clearClientSecret}
                onChange={(e) => setClientSecret(e.target.value)}
                placeholder={
                  config?.hasClientSecret
                    ? t("ce.oauth2Sso.keepExistingSecretPlaceholder", {
                        defaultValue: "Leave blank to keep existing"
                      })
                    : t("ce.oauth2Sso.secretPlaceholder", { defaultValue: "Secret" })
                }
              />
              {config?.hasClientSecret && (
                <label htmlFor="ce-oauth2-clear-secret" className="mt-1 flex items-center gap-2 text-xs text-muted">
                  <input
                    id="ce-oauth2-clear-secret"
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
            </Field>
            <Field>
              <FieldLabel htmlFor="ce-oauth2-scopes">
                {t("ce.oauth2Sso.scopesLabel", { defaultValue: "Scopes" })}
              </FieldLabel>
              <Input
                id="ce-oauth2-scopes"
                value={scopes}
                onChange={(e) => setScopes(e.target.value)}
              />
            </Field>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
            <Field>
              <FieldLabel htmlFor="ce-oauth2-email-claim">
                {t("ce.oauth2Sso.emailClaimLabel", { defaultValue: "Email Claim" })}
              </FieldLabel>
              <Input
                id="ce-oauth2-email-claim"
                value={emailClaim}
                onChange={(e) => setEmailClaim(e.target.value)}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="ce-oauth2-name-claim">
                {t("ce.oauth2Sso.nameClaimLabel", { defaultValue: "Name Claim" })}
              </FieldLabel>
              <Input
                id="ce-oauth2-name-claim"
                value={nameClaim}
                onChange={(e) => setNameClaim(e.target.value)}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="ce-oauth2-groups-claim">
                {t("ce.oauth2Sso.groupsClaimLabel", { defaultValue: "Groups Claim" })}
              </FieldLabel>
              <Input
                id="ce-oauth2-groups-claim"
                value={groupsClaim}
                onChange={(e) => setGroupsClaim(e.target.value)}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="ce-oauth2-allowed-domains">
                {t("ce.oauth2Sso.allowedDomainsLabel", { defaultValue: "Allowed Email Domains" })}
              </FieldLabel>
              <Input
                id="ce-oauth2-allowed-domains"
                placeholder="corp.example.com, partner.io"
                value={allowedEmailDomains}
                onChange={(e) => setAllowedEmailDomains(e.target.value)}
              />
            </Field>
          </div>

          <div className="flex flex-wrap gap-6 text-sm">
            <label htmlFor="ce-oauth2-active" className="flex items-center gap-2">
              <input
                id="ce-oauth2-active"
                type="checkbox"
                checked={isActive}
                onChange={(e) => setIsActive(e.target.checked)}
              />
              {t("ce.oauth2Sso.enableLabel", { defaultValue: "Enable CE OAuth 2.0 / OIDC SSO" })}
            </label>
            <label htmlFor="ce-oauth2-pkce" className="flex items-center gap-2">
              <input
                id="ce-oauth2-pkce"
                type="checkbox"
                checked={usePkce}
                onChange={(e) => setUsePkce(e.target.checked)}
              />
              {t("ce.oauth2Sso.usePkceLabel", { defaultValue: "Use PKCE (S256)" })}
            </label>
            <label htmlFor="ce-oauth2-sync-groups" className="flex items-center gap-2">
              <input
                id="ce-oauth2-sync-groups"
                type="checkbox"
                checked={manageGroupMemberships}
                onChange={(e) => setManageGroupMemberships(e.target.checked)}
              />
              {t("ce.oauth2Sso.syncGroupsLabel", { defaultValue: "Sync Group Memberships" })}
            </label>
            <label htmlFor="ce-oauth2-enforce-sso" className="flex items-center gap-2">
              <input
                id="ce-oauth2-enforce-sso"
                type="checkbox"
                checked={enforceSso}
                onChange={(e) => setEnforceSso(e.target.checked)}
              />
              {t("ce.sso.enforceSsoLabel", { defaultValue: "Enforce SSO (Lockout-safe)" })}
            </label>
          </div>

          <div className="flex items-center gap-2">
            <Button type="submit" isPending={isSaving} isDisabled={!canEdit}>
              {t("ce.oauth2Sso.saveButton", { defaultValue: "Save CE OAuth2 / OIDC Config" })}
            </Button>
            {config && canDelete && (
              <Button
                type="button"
                variant="danger"
                isPending={isDeleting}
                onClick={handleDelete}
              >
                {t("ce.oauth2Sso.deleteButton", { defaultValue: "Delete Config" })}
              </Button>
            )}
          </div>
        </form>
      </CardContent>
    </Card>
  );
};
