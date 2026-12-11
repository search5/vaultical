import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Alert } from "@infisical/cipher/ui/alert";
import { Badge } from "@infisical/cipher/ui/badge";
import { Button } from "@infisical/cipher/ui/button";
import { Field } from "@infisical/cipher/ui/field";
import { Input } from "@infisical/cipher/ui/input";
import { Stack } from "@infisical/cipher/ui/layout";
import { SettingsCard } from "@infisical/cipher/ui/settings-card";
import { toast } from "@infisical/cipher/ui/sonner";

import { OrgPermissionActions, OrgPermissionSubjects } from "@app/context";

import { useOrgPermission } from "../../../access/permissions";
import { useV4Adapter } from "../../../data/adapters";

const extractErrorMessage = (err: unknown, fallback: string) => {
  const axiosMsg = (err as { response?: { data?: { message?: string } } })?.response?.data?.message;
  if (typeof axiosMsg === "string" && axiosMsg.trim()) return axiosMsg;
  if (err instanceof Error && err.message) return err.message;
  return fallback;
};

const formatDateTime = (iso: string | null) => {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
};

export const CeScimSection = () => {
  const { t } = useTranslation();
  const sso = useV4Adapter("sso");
  const { permission } = useOrgPermission();
  const canCreate = permission.can(OrgPermissionActions.Create, OrgPermissionSubjects.Scim);
  const canDelete = permission.can(OrgPermissionActions.Delete, OrgPermissionSubjects.Scim);

  const { data: tokens = [], isPending: isLoadingTokens } = sso.useCeScimTokens();
  const {
    data: events = [],
    isPending: isLoadingEvents,
    refetch: refetchEvents
  } = sso.useCeScimEvents(50);
  const { data: prerequisites } = sso.useCeScimPrerequisites();
  const prerequisitesMissing = prerequisites ? !prerequisites.ready : false;
  const createToken = sso.useCreateCeScimToken();
  const deleteToken = sso.useDeleteCeScimToken();

  const [description, setDescription] = useState("");
  const [ttlDays, setTtlDays] = useState("90");
  const [newlyCreatedToken, setNewlyCreatedToken] = useState<string | null>(null);

  const scimBaseUrl =
    typeof window !== "undefined" ? `${window.location.origin}/api/v1/ce/scim/v2` : "/api/v1/ce/scim/v2";

  const handleCopy = async (value: string, label: string) => {
    try {
      await navigator.clipboard.writeText(value);
      toast.success(
        t("ce.scim.copiedToClipboard", {
          label,
          defaultValue: "{{label}} copied to clipboard."
        })
      );
    } catch {
      toast.error(
        t("ce.scim.copyFailed", {
          label,
          defaultValue: "Failed to copy {{label}}."
        })
      );
    }
  };

  const handleCreateToken = async () => {
    try {
      const parsedTtl = ttlDays.trim() ? Number.parseInt(ttlDays.trim(), 10) : null;
      const result = await createToken.mutateAsync({
        description: description.trim() || "SCIM Token",
        ttlDays: parsedTtl && !Number.isNaN(parsedTtl) ? parsedTtl : null
      });
      setNewlyCreatedToken(result.scimToken);
      setDescription("");
      toast.success(
        t("ce.scim.tokenCreated", { defaultValue: "CE SCIM 2.0 Bearer token created." })
      );
    } catch (err) {
      toast.error(
        extractErrorMessage(
          err,
          t("ce.scim.createTokenFailed", { defaultValue: "Failed to create SCIM token." })
        )
      );
    }
  };

  const handleRevokeToken = async (tokenId: string) => {
    try {
      await deleteToken.mutateAsync(tokenId);
      toast.success(t("ce.scim.tokenRevoked", { defaultValue: "SCIM token revoked." }));
    } catch (err) {
      toast.error(
        extractErrorMessage(
          err,
          t("ce.scim.revokeTokenFailed", { defaultValue: "Failed to revoke SCIM token." })
        )
      );
    }
  };

  const getStatusBadgeText = () => {
    if (tokens.length === 0) return t("ce.scim.noTokens", { defaultValue: "No Tokens" });
    if (tokens.length === 1) {
      return t("ce.scim.activeTokenSingular", {
        count: tokens.length,
        defaultValue: "{{count}} Active Token"
      });
    }
    return t("ce.scim.activeTokensPlural", {
      count: tokens.length,
      defaultValue: "{{count}} Active Tokens"
    });
  };

  return (
    <Stack gap={16} data-testid="ce-scim-section">
      <SettingsCard
        title={t("ce.scim.title", { defaultValue: "CE SCIM 2.0 Provisioning" })}
        description={t("ce.scim.description", {
          defaultValue:
            "Automate user and CE group provisioning from Okta, Entra ID, Google Workspace, or any RFC 7643/7644 SCIM 2.0 identity provider."
        })}
        badges={
          <Badge tone={tokens.length > 0 ? "ok" : undefined} data-testid="ce-scim-status-badge">
            {getStatusBadgeText()}
          </Badge>
        }
      >
        <Stack gap={16}>
          <Field label={t("ce.scim.baseUrlLabel", { defaultValue: "SCIM 2.0 Base URL" })}>
            <div style={{ display: "flex", gap: 8 }}>
              <Input readOnly data-testid="ce-scim-base-url" value={scimBaseUrl} />
              <Button
                type="button"
                variant="outline"
                onClick={() =>
                  handleCopy(
                    scimBaseUrl,
                    t("ce.scim.baseUrlLabelName", { defaultValue: "SCIM Base URL" })
                  )
                }
              >
                {t("ce.scim.copyUrlButton", { defaultValue: "Copy URL" })}
              </Button>
            </div>
          </Field>

          {prerequisitesMissing && (
            <Alert
              tone="warn"
              data-testid="ce-scim-prerequisites-alert"
              title={t("ce.scim.prerequisitesTitle", { defaultValue: "SCIM is not ready to be enabled" })}
            >
              {t("ce.scim.prerequisitesBody", {
                defaultValue: "To issue a token, this organization needs {{missing}}.",
                missing: prerequisites?.missing.join(` ${t("ce.scim.and", { defaultValue: "and" })} `)
              })}
            </Alert>
          )}

          <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: 12 }}>
            <Field
              label={t("ce.scim.tokenDescriptionLabel", { defaultValue: "Token Description" })}
            >
              <Input
                data-testid="ce-scim-description-input"
                placeholder={t("ce.scim.tokenDescriptionPlaceholder", {
                  defaultValue: "Okta Production SCIM"
                })}
                value={description}
                disabled={!canCreate || prerequisitesMissing}
                onChange={(e) => setDescription(e.target.value)}
              />
            </Field>
            <Field label={t("ce.scim.ttlLabel", { defaultValue: "TTL (days, optional)" })}>
              <Input
                data-testid="ce-scim-ttl-input"
                type="number"
                min={1}
                max={3650}
                placeholder="90"
                value={ttlDays}
                disabled={!canCreate || prerequisitesMissing}
                onChange={(e) => setTtlDays(e.target.value)}
              />
            </Field>
          </div>

          <div>
            <Button
              type="button"
              variant="accent"
              data-testid="ce-scim-create-token-btn"
              disabled={!canCreate || prerequisitesMissing || createToken.isPending}
              onClick={handleCreateToken}
            >
              {t("ce.scim.generateTokenButton", { defaultValue: "Generate SCIM Token" })}
            </Button>
          </div>

          {newlyCreatedToken && (
            <Alert
              tone="ok"
              title={t("ce.scim.newTokenTitle", {
                defaultValue: "Copy Your New SCIM Bearer Token"
              })}
              data-testid="ce-scim-new-token-banner"
              actions={
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => setNewlyCreatedToken(null)}
                >
                  {t("ce.common.dismiss", { defaultValue: "Dismiss" })}
                </Button>
              }
            >
              <Stack gap={8}>
                <span>
                  {t("ce.scim.v4NewTokenWarning", {
                    defaultValue:
                      "This token is displayed only once. Store it securely in your IdP."
                  })}
                </span>
                <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                  <code data-testid="ce-scim-new-token-value">{newlyCreatedToken}</code>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() =>
                      handleCopy(
                        newlyCreatedToken,
                        t("ce.scim.tokenLabelName", { defaultValue: "SCIM Token" })
                      )
                    }
                  >
                    {t("ce.common.copy", { defaultValue: "Copy" })}
                  </Button>
                </div>
              </Stack>
            </Alert>
          )}

          <div data-testid="ce-scim-tokens-list">
            {isLoadingTokens && (
              <div>{t("ce.scim.loadingTokens", { defaultValue: "Loading SCIM tokens..." })}</div>
            )}
            {!isLoadingTokens && tokens.length === 0 && (
              <div>
                {t("ce.scim.emptyTokens", {
                  defaultValue: "No SCIM Bearer tokens have been created yet."
                })}
              </div>
            )}
            {!isLoadingTokens && tokens.length > 0 && (
              <table style={{ width: "100%", textAlign: "left", fontSize: 12 }}>
                <thead>
                  <tr>
                    <th>{t("ce.scim.colDescription", { defaultValue: "Description" })}</th>
                    <th>{t("ce.scim.colPrefix", { defaultValue: "Prefix" })}</th>
                    <th>{t("ce.scim.colExpires", { defaultValue: "Expires" })}</th>
                    <th>{t("ce.scim.colLastUsed", { defaultValue: "Last Used" })}</th>
                    <th>{t("ce.scim.colActions", { defaultValue: "Actions" })}</th>
                  </tr>
                </thead>
                <tbody>
                  {tokens.map((tok) => (
                    <tr key={tok.id}>
                      <td>
                        {tok.description ||
                          t("ce.scim.defaultTokenDescription", { defaultValue: "SCIM Token" })}
                      </td>
                      <td>{tok.tokenPrefix}…</td>
                      <td>{formatDateTime(tok.expiresAt)}</td>
                      <td>{formatDateTime(tok.lastUsedAt)}</td>
                      <td>
                        <Button
                          type="button"
                          variant="destructive"
                          size="sm"
                          data-testid={`ce-scim-revoke-${tok.id}`}
                          disabled={!canDelete || deleteToken.isPending}
                          onClick={() => handleRevokeToken(tok.id)}
                        >
                          {t("ce.scim.revokeButton", { defaultValue: "Revoke" })}
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </Stack>
      </SettingsCard>

      <SettingsCard
        title={t("ce.scim.eventsTitle", { defaultValue: "CE SCIM Events" })}
        description={t("ce.scim.eventsDescription", {
          defaultValue: "Recent User and Group provisioning operations received via SCIM 2.0."
        })}
        actions={
          <Button
            type="button"
            variant="ghost"
            size="sm"
            data-testid="ce-scim-events-refresh-btn"
            onClick={() => refetchEvents?.()}
          >
            {t("ce.common.refresh", { defaultValue: "Refresh" })}
          </Button>
        }
        data-testid="ce-scim-events-section"
      >
        <div data-testid="ce-scim-events-list">
          {isLoadingEvents && (
            <div>{t("ce.scim.loadingEvents", { defaultValue: "Loading SCIM events..." })}</div>
          )}
          {!isLoadingEvents && events.length === 0 && (
            <div>
              {t("ce.scim.emptyEvents", {
                defaultValue: "No SCIM provisioning events recorded yet."
              })}
            </div>
          )}
          {!isLoadingEvents && events.length > 0 && (
            <table style={{ width: "100%", textAlign: "left", fontSize: 12 }}>
              <thead>
                <tr>
                  <th>{t("ce.scim.colTime", { defaultValue: "Time" })}</th>
                  <th>{t("ce.scim.colMethod", { defaultValue: "Method" })}</th>
                  <th>{t("ce.scim.colResource", { defaultValue: "Resource" })}</th>
                  <th>{t("ce.scim.colStatus", { defaultValue: "Status" })}</th>
                  <th>{t("ce.scim.colSummary", { defaultValue: "Summary" })}</th>
                </tr>
              </thead>
              <tbody>
                {events.map((ev) => (
                  <tr key={ev.id}>
                    <td>{formatDateTime(ev.createdAt)}</td>
                    <td>{ev.method}</td>
                    <td>{ev.resourceType}</td>
                    <td>{ev.statusCode}</td>
                    <td>{ev.summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </SettingsCard>
    </Stack>
  );
};
