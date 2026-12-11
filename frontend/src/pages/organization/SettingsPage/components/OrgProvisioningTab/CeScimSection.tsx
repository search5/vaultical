import { useState } from "react";
import { useTranslation } from "react-i18next";

import { createNotification } from "@app/components/notifications";
import {
  Alert,
  AlertDescription,
  AlertTitle,
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Input
} from "@app/components/v3";
import { OrgPermissionActions, OrgPermissionSubjects, useOrgPermission } from "@app/context";
import {
  useCreateCeScimToken,
  useDeleteCeScimToken,
  useListCeScimEvents,
  useGetCeScimPrerequisites,
  useListCeScimTokens
} from "@app/hooks/api/scimCe";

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
  const { permission } = useOrgPermission();
  const canCreate = permission.can(OrgPermissionActions.Create, OrgPermissionSubjects.Scim);
  const canDelete = permission.can(OrgPermissionActions.Delete, OrgPermissionSubjects.Scim);

  const { data: tokens = [], isPending: isLoadingTokens } = useListCeScimTokens();
  const {
    data: events = [],
    isPending: isLoadingEvents,
    refetch: refetchEvents
  } = useListCeScimEvents(50);
  const { data: prerequisites } = useGetCeScimPrerequisites();
  const prerequisitesMissing = prerequisites ? !prerequisites.ready : false;
  const createToken = useCreateCeScimToken();
  const deleteToken = useDeleteCeScimToken();

  const [description, setDescription] = useState("");
  const [ttlDays, setTtlDays] = useState("90");
  const [newlyCreatedToken, setNewlyCreatedToken] = useState<string | null>(null);

  const scimBaseUrl =
    typeof window !== "undefined" ? `${window.location.origin}/api/v1/ce/scim/v2` : "/api/v1/ce/scim/v2";

  const handleCopy = async (value: string, label: string) => {
    try {
      await navigator.clipboard.writeText(value);
      createNotification({
        text: t("ce.scim.copiedToClipboard", {
          label,
          defaultValue: "{{label}} copied to clipboard."
        }),
        type: "success"
      });
    } catch {
      createNotification({
        text: t("ce.scim.copyFailed", {
          label,
          defaultValue: "Failed to copy {{label}}."
        }),
        type: "error"
      });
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
      createNotification({
        text: t("ce.scim.tokenCreated", { defaultValue: "CE SCIM 2.0 Bearer token created." }),
        type: "success"
      });
    } catch (err) {
      createNotification({
        text: extractErrorMessage(
          err,
          t("ce.scim.createTokenFailed", { defaultValue: "Failed to create SCIM token." })
        ),
        type: "error"
      });
    }
  };

  const handleRevokeToken = async (tokenId: string) => {
    try {
      await deleteToken.mutateAsync(tokenId);
      createNotification({
        text: t("ce.scim.tokenRevoked", { defaultValue: "SCIM token revoked." }),
        type: "success"
      });
    } catch (err) {
      createNotification({
        text: extractErrorMessage(
          err,
          t("ce.scim.revokeTokenFailed", { defaultValue: "Failed to revoke SCIM token." })
        ),
        type: "error"
      });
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
    <div className="flex flex-col gap-4" data-testid="ce-scim-section">
      <Card>
        <CardHeader className="border-b">
          <div className="flex items-center justify-between gap-2">
            <div>
              <CardTitle>
                {t("ce.scim.title", { defaultValue: "CE SCIM 2.0 Provisioning" })}
              </CardTitle>
              <CardDescription>
                {t("ce.scim.description", {
                  defaultValue:
                    "Automate user and CE group provisioning from Okta, Entra ID, Google Workspace, or any RFC 7643/7644 SCIM 2.0 identity provider."
                })}
              </CardDescription>
            </div>
            <Badge variant={tokens.length > 0 ? "success" : "neutral"} data-testid="ce-scim-status-badge">
              {getStatusBadgeText()}
            </Badge>
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-4 pt-4">
          <div className="flex flex-col gap-1">
            <span className="text-xs font-medium text-muted">
              {t("ce.scim.baseUrlLabel", { defaultValue: "SCIM 2.0 Base URL" })}
            </span>
            <div className="flex items-center gap-2">
              <Input
                readOnly
                aria-label={t("ce.scim.baseUrlLabel", { defaultValue: "SCIM 2.0 Base URL" })}
                data-testid="ce-scim-base-url"
                value={scimBaseUrl}
                className="font-mono text-xs"
              />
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
          </div>

          {prerequisitesMissing && (
            <Alert variant="warning" data-testid="ce-scim-prerequisites-alert">
              <AlertTitle>
                {t("ce.scim.prerequisitesTitle", { defaultValue: "SCIM is not ready to be enabled" })}
              </AlertTitle>
              <AlertDescription>
                {t("ce.scim.prerequisitesBody", {
                  defaultValue: "To issue a token, this organization needs {{missing}}.",
                  missing: prerequisites?.missing.join(` ${t("ce.scim.and", { defaultValue: "and" })} `)
                })}
              </AlertDescription>
            </Alert>
          )}

          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <div className="flex flex-col gap-1 md:col-span-2">
              <span className="text-xs font-medium text-muted">
                {t("ce.scim.tokenDescriptionLabel", { defaultValue: "Token Description" })}
              </span>
              <Input
                aria-label={t("ce.scim.tokenDescriptionLabel", {
                  defaultValue: "Token Description"
                })}
                data-testid="ce-scim-description-input"
                placeholder={t("ce.scim.tokenDescriptionPlaceholder", {
                  defaultValue: "Okta Production SCIM"
                })}
                value={description}
                disabled={!canCreate || prerequisitesMissing}
                onChange={(e) => setDescription(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1">
              <span className="text-xs font-medium text-muted">
                {t("ce.scim.ttlLabel", { defaultValue: "TTL (days, optional)" })}
              </span>
              <Input
                aria-label={t("ce.scim.ttlLabel", { defaultValue: "TTL (days, optional)" })}
                data-testid="ce-scim-ttl-input"
                type="number"
                min={1}
                max={3650}
                placeholder="90"
                value={ttlDays}
                disabled={!canCreate || prerequisitesMissing}
                onChange={(e) => setTtlDays(e.target.value)}
              />
            </div>
          </div>

          <div>
            <Button
              type="button"
              variant="project"
              data-testid="ce-scim-create-token-btn"
              isDisabled={!canCreate || prerequisitesMissing}
              isPending={createToken.isPending}
              onClick={handleCreateToken}
            >
              {t("ce.scim.generateTokenButton", { defaultValue: "Generate SCIM Token" })}
            </Button>
          </div>

          {newlyCreatedToken && (
            <Alert variant="success" data-testid="ce-scim-new-token-banner">
              <AlertTitle>
                {t("ce.scim.newTokenTitle", { defaultValue: "Copy Your New SCIM Bearer Token" })}
              </AlertTitle>
              <AlertDescription className="flex flex-col gap-2">
                <span>
                  {t("ce.scim.newTokenWarning", {
                    defaultValue:
                      "This token is displayed only once. Store it securely in your identity provider."
                  })}
                </span>
                <div className="flex items-center gap-2">
                  <code
                    data-testid="ce-scim-new-token-value"
                    className="flex-1 break-all rounded border border-border bg-background/60 px-2 py-1 font-mono text-xs"
                  >
                    {newlyCreatedToken}
                  </code>
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    onClick={() =>
                      handleCopy(
                        newlyCreatedToken,
                        t("ce.scim.tokenLabelName", { defaultValue: "SCIM Token" })
                      )
                    }
                  >
                    {t("ce.common.copy", { defaultValue: "Copy" })}
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    onClick={() => setNewlyCreatedToken(null)}
                  >
                    {t("ce.common.dismiss", { defaultValue: "Dismiss" })}
                  </Button>
                </div>
              </AlertDescription>
            </Alert>
          )}

          <div className="flex flex-col gap-2" data-testid="ce-scim-tokens-list">
            <span className="text-xs font-medium text-muted">
              {t("ce.scim.issuedTokensLabel", { defaultValue: "Issued SCIM Tokens" })}
            </span>
            {isLoadingTokens && (
              <div className="text-sm text-muted">
                {t("ce.scim.loadingTokens", { defaultValue: "Loading SCIM tokens..." })}
              </div>
            )}
            {!isLoadingTokens && tokens.length === 0 && (
              <div className="rounded-md border border-border p-3 text-sm text-muted">
                {t("ce.scim.emptyTokens", {
                  defaultValue: "No SCIM Bearer tokens have been created yet."
                })}
              </div>
            )}
            {!isLoadingTokens && tokens.length > 0 && (
              <div className="overflow-x-auto rounded-md border border-border">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-border bg-container/40 text-muted">
                    <tr>
                      <th className="px-3 py-2">
                        {t("ce.scim.colDescription", { defaultValue: "Description" })}
                      </th>
                      <th className="px-3 py-2">
                        {t("ce.scim.colPrefix", { defaultValue: "Prefix" })}
                      </th>
                      <th className="px-3 py-2">
                        {t("ce.scim.colExpires", { defaultValue: "Expires" })}
                      </th>
                      <th className="px-3 py-2">
                        {t("ce.scim.colLastUsed", { defaultValue: "Last Used" })}
                      </th>
                      <th className="px-3 py-2 text-right">
                        {t("ce.scim.colActions", { defaultValue: "Actions" })}
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {tokens.map((tok) => (
                      <tr key={tok.id} className="border-b border-border last:border-b-0">
                        <td className="px-3 py-2 font-medium">
                          {tok.description ||
                            t("ce.scim.defaultTokenDescription", { defaultValue: "SCIM Token" })}
                        </td>
                        <td className="px-3 py-2 font-mono">{tok.tokenPrefix}…</td>
                        <td className="px-3 py-2">{formatDateTime(tok.expiresAt)}</td>
                        <td className="px-3 py-2">{formatDateTime(tok.lastUsedAt)}</td>
                        <td className="px-3 py-2 text-right">
                          <Button
                            type="button"
                            variant="danger"
                            size="xs"
                            data-testid={`ce-scim-revoke-${tok.id}`}
                            isDisabled={!canDelete}
                            isPending={deleteToken.isPending}
                            onClick={() => handleRevokeToken(tok.id)}
                          >
                            {t("ce.scim.revokeButton", { defaultValue: "Revoke" })}
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </CardContent>
      </Card>

      <Card data-testid="ce-scim-events-section">
        <CardHeader className="border-b">
          <div className="flex items-center justify-between gap-2">
            <div>
              <CardTitle>
                {t("ce.scim.eventsTitle", { defaultValue: "CE SCIM Events" })}
              </CardTitle>
              <CardDescription>
                {t("ce.scim.eventsDescription", {
                  defaultValue:
                    "Recent User and Group provisioning operations received via SCIM 2.0."
                })}
              </CardDescription>
            </div>
            <Button
              type="button"
              variant="outline"
              size="xs"
              data-testid="ce-scim-refresh-events-btn"
              onClick={() => refetchEvents()}
            >
              {t("ce.common.refresh", { defaultValue: "Refresh" })}
            </Button>
          </div>
        </CardHeader>
        <CardContent className="pt-4" data-testid="ce-scim-events-list">
          {isLoadingEvents && (
            <div className="text-sm text-muted">
              {t("ce.scim.loadingEvents", { defaultValue: "Loading SCIM events..." })}
            </div>
          )}
          {!isLoadingEvents && events.length === 0 && (
            <div className="rounded-md border border-border p-3 text-sm text-muted">
              {t("ce.scim.emptyEvents", {
                defaultValue: "No SCIM provisioning events recorded yet."
              })}
            </div>
          )}
          {!isLoadingEvents && events.length > 0 && (
            <div className="overflow-x-auto rounded-md border border-border">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-border bg-container/40 text-muted">
                  <tr>
                    <th className="px-3 py-2">
                      {t("ce.scim.colTime", { defaultValue: "Time" })}
                    </th>
                    <th className="px-3 py-2">
                      {t("ce.scim.colMethod", { defaultValue: "Method" })}
                    </th>
                    <th className="px-3 py-2">
                      {t("ce.scim.colResource", { defaultValue: "Resource" })}
                    </th>
                    <th className="px-3 py-2">
                      {t("ce.scim.colStatus", { defaultValue: "Status" })}
                    </th>
                    <th className="px-3 py-2">
                      {t("ce.scim.colSummary", { defaultValue: "Summary" })}
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {events.map((ev) => (
                    <tr key={ev.id} className="border-b border-border last:border-b-0">
                      <td className="px-3 py-2 whitespace-nowrap">{formatDateTime(ev.createdAt)}</td>
                      <td className="px-3 py-2 font-mono">{ev.method}</td>
                      <td className="px-3 py-2">{ev.resourceType}</td>
                      <td className="px-3 py-2 font-mono">{ev.statusCode}</td>
                      <td className="px-3 py-2">{ev.summary}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
};
