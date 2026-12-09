import { useEffect, useState } from "react";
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
import { OrgPermissionSsoActions, OrgPermissionSubjects, useOrgPermission } from "@app/context";
import {
  useDeleteCeLdapConfig,
  useGetCeLdapConfig,
  useTestCeLdapConnection,
  useUpsertCeLdapConfig
} from "@app/hooks/api/ldapSsoCe";

const parseDomainsInput = (raw: string): string[] =>
  raw
    .split(",")
    .map((d) => d.trim().toLowerCase().replace(/^@+/, ""))
    .filter(Boolean);

const extractErrorMessage = (err: unknown, fallback: string) => {
  const axiosMsg = (err as { response?: { data?: { message?: string } } })?.response?.data?.message;
  if (typeof axiosMsg === "string" && axiosMsg.trim()) return axiosMsg;
  if (err instanceof Error && err.message) return err.message;
  return fallback;
};

export const CeLdapSsoSection = () => {
  const { t } = useTranslation();
  const { permission } = useOrgPermission();
  const canEdit = permission.can(OrgPermissionSsoActions.Edit, OrgPermissionSubjects.Sso);
  const canDelete = permission.can(OrgPermissionSsoActions.Delete, OrgPermissionSubjects.Sso);

  const { data: config, isPending } = useGetCeLdapConfig();
  const upsertConfig = useUpsertCeLdapConfig();
  const deleteConfig = useDeleteCeLdapConfig();
  const testConnection = useTestCeLdapConnection();

  const [isActive, setIsActive] = useState(false);
  const [url, setUrl] = useState("");
  const [bindDN, setBindDN] = useState("");
  const [bindPass, setBindPass] = useState("");
  const [searchBase, setSearchBase] = useState("");
  const [searchFilter, setSearchFilter] = useState("(uid={{username}})");
  const [uniqueUserAttribute, setUniqueUserAttribute] = useState("uid");
  const [emailAttribute, setEmailAttribute] = useState("mail");
  const [firstNameAttribute, setFirstNameAttribute] = useState("givenName");
  const [lastNameAttribute, setLastNameAttribute] = useState("sn");
  const [groupSearchBase, setGroupSearchBase] = useState("");
  const [groupSearchFilter, setGroupSearchFilter] = useState(
    "(|(member={{dn}})(memberUid={{username}}))"
  );
  const [groupNameAttribute, setGroupNameAttribute] = useState("cn");
  const [caCert, setCaCert] = useState("");
  const [tlsRejectUnauthorized, setTlsRejectUnauthorized] = useState(true);
  const [useStartTls, setUseStartTls] = useState(false);
  const [enforceSso, setEnforceSso] = useState(false);
  const [resolveNestedGroups, setResolveNestedGroups] = useState(false);
  const [periodicSyncEnabled, setPeriodicSyncEnabled] = useState(false);
  const [allowedEmailDomains, setAllowedEmailDomains] = useState("");
  const [autoProvisionUsers, setAutoProvisionUsers] = useState(true);
  const [manageGroupMemberships, setManageGroupMemberships] = useState(false);
  const [testBanner, setTestBanner] = useState<{
    kind: "success" | "error";
    text: string;
  } | null>(null);

  useEffect(() => {
    if (!config) {
      setIsActive(false);
      setUrl("");
      setBindDN("");
      setBindPass("");
      setSearchBase("");
      setSearchFilter("(uid={{username}})");
      setUniqueUserAttribute("uid");
      setEmailAttribute("mail");
      setFirstNameAttribute("givenName");
      setLastNameAttribute("sn");
      setGroupSearchBase("");
      setGroupSearchFilter("(|(member={{dn}})(memberUid={{username}}))");
      setGroupNameAttribute("cn");
      setCaCert("");
      setTlsRejectUnauthorized(true);
      setAllowedEmailDomains("");
      setAutoProvisionUsers(true);
      setManageGroupMemberships(false);
      return;
    }
    setIsActive(config.isActive);
    setUrl(config.url);
    setBindDN(config.bindDN);
    setBindPass("");
    setSearchBase(config.searchBase);
    setSearchFilter(config.searchFilter);
    setUniqueUserAttribute(config.uniqueUserAttribute);
    setEmailAttribute(config.emailAttribute);
    setFirstNameAttribute(config.firstNameAttribute);
    setLastNameAttribute(config.lastNameAttribute);
    setGroupSearchBase(config.groupSearchBase ?? "");
    setGroupSearchFilter(config.groupSearchFilter);
    setGroupNameAttribute(config.groupNameAttribute);
    setCaCert(config.caCert ?? "");
    setTlsRejectUnauthorized(config.tlsRejectUnauthorized);
    setUseStartTls(Boolean(config.useStartTls));
    setEnforceSso(Boolean(config.enforceSso));
    setResolveNestedGroups(Boolean(config.resolveNestedGroups));
    setPeriodicSyncEnabled(Boolean(config.periodicSyncEnabled));
    setAllowedEmailDomains(config.allowedEmailDomains.join(", "));
    setAutoProvisionUsers(config.autoProvisionUsers);
    setManageGroupMemberships(config.manageGroupMemberships);
  }, [config]);

  const handleSave = async () => {
    try {
      await upsertConfig.mutateAsync({
        isActive,
        url: url.trim(),
        bindDN: bindDN.trim(),
        bindPass: bindPass.trim() || undefined,
        searchBase: searchBase.trim(),
        searchFilter: searchFilter.trim() || "(uid={{username}})",
        uniqueUserAttribute: uniqueUserAttribute.trim() || "uid",
        emailAttribute: emailAttribute.trim() || "mail",
        firstNameAttribute: firstNameAttribute.trim() || "givenName",
        lastNameAttribute: lastNameAttribute.trim() || "sn",
        groupSearchBase: groupSearchBase.trim() || null,
        groupSearchFilter:
          groupSearchFilter.trim() || "(|(member={{dn}})(memberUid={{username}}))",
        groupNameAttribute: groupNameAttribute.trim() || "cn",
        caCert: caCert.trim() || null,
        tlsRejectUnauthorized,
        useStartTls,
        enforceSso,
        resolveNestedGroups,
        periodicSyncEnabled,
        allowedEmailDomains: parseDomainsInput(allowedEmailDomains),
        autoProvisionUsers,
        manageGroupMemberships
      });
      setBindPass("");
      createNotification({
        text: t("ce.ldapSso.saved", { defaultValue: "CE LDAP SSO configuration saved." }),
        type: "success"
      });
    } catch (err) {
      createNotification({
        text: extractErrorMessage(
          err,
          t("ce.ldapSso.saveFailed", { defaultValue: "Failed to save CE LDAP SSO configuration." })
        ),
        type: "error"
      });
    }
  };

  const handleTestConnection = async () => {
    setTestBanner(null);
    try {
      const res = await testConnection.mutateAsync({
        url: url.trim(),
        bindDN: bindDN.trim(),
        bindPass: bindPass.trim() || undefined,
        searchBase: searchBase.trim(),
        caCert: caCert.trim() || null,
        tlsRejectUnauthorized
      });
      const text = t("ce.ldapSso.testSucceeded", {
        latencyMs: res.latencyMs,
        sampleEntryCount: res.sampleEntryCount,
        defaultValue:
          "LDAP connection succeeded ({{latencyMs}}ms, sample entries: {{sampleEntryCount}})."
      });
      setTestBanner({ kind: "success", text });
      createNotification({ text, type: "success" });
    } catch (err) {
      const text = extractErrorMessage(
        err,
        t("ce.ldapSso.testFailed", { defaultValue: "LDAP connection test failed." })
      );
      setTestBanner({ kind: "error", text });
      createNotification({ text, type: "error" });
    }
  };

  const handleDelete = async () => {
    try {
      await deleteConfig.mutateAsync();
      setTestBanner(null);
      createNotification({
        text: t("ce.ldapSso.deleted", { defaultValue: "CE LDAP SSO configuration deleted." }),
        type: "success"
      });
    } catch (err) {
      createNotification({
        text: extractErrorMessage(
          err,
          t("ce.ldapSso.deleteFailed", {
            defaultValue: "Failed to delete CE LDAP SSO configuration."
          })
        ),
        type: "error"
      });
    }
  };

  let statusLabel = t("ce.common.notConfigured", { defaultValue: "Not configured" });
  let statusVariant: "success" | "neutral" = "neutral";
  if (config) {
    statusLabel = config.isActive
      ? t("ce.common.active", { defaultValue: "Active" })
      : t("ce.common.inactive", { defaultValue: "Inactive" });
    statusVariant = config.isActive ? "success" : "neutral";
  }

  return (
    <Card data-testid="ce-ldap-sso-section">
      <CardHeader className="border-b">
        <div className="flex items-center justify-between gap-2">
          <div>
            <CardTitle>{t("ce.ldapSso.title", { defaultValue: "CE LDAP SSO" })}</CardTitle>
            <CardDescription>
              {t("ce.ldapSso.description", {
                defaultValue:
                  "Connect an LDAPv3 or Active Directory server for organization sign-in and optional CE group synchronization."
              })}
            </CardDescription>
          </div>
          <Badge variant={statusVariant} data-testid="ce-ldap-status-badge">
            {statusLabel}
          </Badge>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-4 pt-4">
        {isPending ? (
          <div className="text-sm text-muted">
            {t("ce.ldapSso.loading", { defaultValue: "Loading LDAP configuration..." })}
          </div>
        ) : (
          <>
            <div className="flex flex-wrap items-center gap-6">
              <label htmlFor="ce-ldap-active" className="flex items-center gap-2 text-sm">
                <input
                  id="ce-ldap-active"
                  type="checkbox"
                  checked={isActive}
                  disabled={!canEdit}
                  onChange={(e) => setIsActive(e.target.checked)}
                />
                {t("ce.ldapSso.enableLabel", { defaultValue: "Enable CE LDAP SSO" })}
              </label>
              <label htmlFor="ce-ldap-auto-provision" className="flex items-center gap-2 text-sm">
                <input
                  id="ce-ldap-auto-provision"
                  type="checkbox"
                  checked={autoProvisionUsers}
                  disabled={!canEdit}
                  onChange={(e) => setAutoProvisionUsers(e.target.checked)}
                />
                {t("ce.ldapSso.autoProvisionLabel", {
                  defaultValue: "Auto-provision users on first login"
                })}
              </label>
              <label htmlFor="ce-ldap-manage-groups" className="flex items-center gap-2 text-sm">
                <input
                  id="ce-ldap-manage-groups"
                  type="checkbox"
                  checked={manageGroupMemberships}
                  disabled={!canEdit}
                  onChange={(e) => setManageGroupMemberships(e.target.checked)}
                />
                {t("ce.ldapSso.manageGroupsLabel", {
                  defaultValue: "Sync LDAP groups to CE Groups"
                })}
              </label>
              <label htmlFor="ce-ldap-tls-verify" className="flex items-center gap-2 text-sm">
                <input
                  id="ce-ldap-tls-verify"
                  type="checkbox"
                  checked={tlsRejectUnauthorized}
                  disabled={!canEdit}
                  onChange={(e) => setTlsRejectUnauthorized(e.target.checked)}
                />
                {t("ce.ldapSso.verifyTlsLabel", { defaultValue: "Verify TLS certificate" })}
              </label>
              <label htmlFor="ce-ldap-starttls" className="flex items-center gap-2 text-sm">
                <input
                  id="ce-ldap-starttls"
                  type="checkbox"
                  checked={useStartTls}
                  disabled={!canEdit}
                  onChange={(e) => setUseStartTls(e.target.checked)}
                />
                {t("ce.ldapSso.useStartTlsLabel", { defaultValue: "Use StartTLS" })}
              </label>
              <label htmlFor="ce-ldap-nested-groups" className="flex items-center gap-2 text-sm">
                <input
                  id="ce-ldap-nested-groups"
                  type="checkbox"
                  checked={resolveNestedGroups}
                  disabled={!canEdit}
                  onChange={(e) => setResolveNestedGroups(e.target.checked)}
                />
                {t("ce.ldapSso.resolveNestedGroupsLabel", { defaultValue: "Resolve Nested Groups (AD)" })}
              </label>
              <label htmlFor="ce-ldap-periodic-sync" className="flex items-center gap-2 text-sm">
                <input
                  id="ce-ldap-periodic-sync"
                  type="checkbox"
                  checked={periodicSyncEnabled}
                  disabled={!canEdit}
                  onChange={(e) => setPeriodicSyncEnabled(e.target.checked)}
                />
                {t("ce.ldapSso.periodicSyncLabel", { defaultValue: "Periodic Group Sync" })}
              </label>
              <label htmlFor="ce-ldap-enforce-sso" className="flex items-center gap-2 text-sm">
                <input
                  id="ce-ldap-enforce-sso"
                  type="checkbox"
                  checked={enforceSso}
                  disabled={!canEdit}
                  onChange={(e) => setEnforceSso(e.target.checked)}
                />
                {t("ce.sso.enforceSsoLabel", { defaultValue: "Enforce SSO (Lockout-safe)" })}
              </label>
            </div>

            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="flex flex-col gap-1">
                <span className="text-xs font-medium text-muted">
                  {t("ce.ldapSso.urlLabel", { defaultValue: "LDAP URL" })}
                </span>
                <Input
                  id="ce-ldap-url"
                  aria-label={t("ce.ldapSso.urlLabel", { defaultValue: "LDAP URL" })}
                  data-testid="ce-ldap-url-input"
                  placeholder="ldap://ldap.example.com:389"
                  value={url}
                  disabled={!canEdit}
                  onChange={(e) => setUrl(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-xs font-medium text-muted">
                  {t("ce.ldapSso.bindDnLabel", { defaultValue: "Bind DN" })}
                </span>
                <Input
                  id="ce-ldap-bind-dn"
                  aria-label={t("ce.ldapSso.bindDnLabel", { defaultValue: "Bind DN" })}
                  data-testid="ce-ldap-bind-dn-input"
                  placeholder="cn=readonly,dc=example,dc=com"
                  value={bindDN}
                  disabled={!canEdit}
                  onChange={(e) => setBindDN(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-xs font-medium text-muted">
                  {config?.hasBindPass
                    ? t("ce.ldapSso.bindPasswordStoredLabel", {
                        defaultValue: "Bind Password (saved — leave blank to keep)"
                      })
                    : t("ce.ldapSso.bindPasswordLabel", { defaultValue: "Bind Password" })}
                </span>
                <Input
                  id="ce-ldap-bind-pass"
                  aria-label={t("ce.ldapSso.bindPasswordLabel", { defaultValue: "Bind Password" })}
                  data-testid="ce-ldap-bind-pass-input"
                  type="password"
                  placeholder={
                    config?.hasBindPass
                      ? "••••••••"
                      : t("ce.ldapSso.bindPasswordPlaceholder", {
                          defaultValue: "Enter service bind password"
                        })
                  }
                  value={bindPass}
                  disabled={!canEdit}
                  onChange={(e) => setBindPass(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-xs font-medium text-muted">
                  {t("ce.ldapSso.searchBaseLabel", { defaultValue: "User Search Base" })}
                </span>
                <Input
                  id="ce-ldap-search-base"
                  aria-label={t("ce.ldapSso.searchBaseLabel", {
                    defaultValue: "User Search Base"
                  })}
                  data-testid="ce-ldap-search-base-input"
                  placeholder="ou=users,dc=example,dc=com"
                  value={searchBase}
                  disabled={!canEdit}
                  onChange={(e) => setSearchBase(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-xs font-medium text-muted">
                  {t("ce.ldapSso.searchFilterLabel", { defaultValue: "User Search Filter" })}
                </span>
                <Input
                  id="ce-ldap-search-filter"
                  aria-label={t("ce.ldapSso.searchFilterLabel", {
                    defaultValue: "User Search Filter"
                  })}
                  data-testid="ce-ldap-search-filter-input"
                  value={searchFilter}
                  disabled={!canEdit}
                  onChange={(e) => setSearchFilter(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-xs font-medium text-muted">
                  {t("ce.ldapSso.allowedDomainsLabel", {
                    defaultValue: "Allowed Email Domains (comma-separated, optional)"
                  })}
                </span>
                <Input
                  id="ce-ldap-allowed-domains"
                  aria-label={t("ce.ldapSso.allowedDomainsAria", {
                    defaultValue: "Allowed Email Domains"
                  })}
                  data-testid="ce-ldap-allowed-domains-input"
                  placeholder="example.com, corp.local"
                  value={allowedEmailDomains}
                  disabled={!canEdit}
                  onChange={(e) => setAllowedEmailDomains(e.target.value)}
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
              <div className="flex flex-col gap-1">
                <span className="text-xs font-medium text-muted">
                  {t("ce.ldapSso.uniqueUserAttrLabel", { defaultValue: "Unique User Attr" })}
                </span>
                <Input
                  id="ce-ldap-unique-attr"
                  aria-label={t("ce.ldapSso.uniqueUserAttrLabel", {
                    defaultValue: "Unique User Attr"
                  })}
                  value={uniqueUserAttribute}
                  disabled={!canEdit}
                  onChange={(e) => setUniqueUserAttribute(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-xs font-medium text-muted">
                  {t("ce.ldapSso.emailAttrLabel", { defaultValue: "Email Attr" })}
                </span>
                <Input
                  id="ce-ldap-email-attr"
                  aria-label={t("ce.ldapSso.emailAttrLabel", { defaultValue: "Email Attr" })}
                  value={emailAttribute}
                  disabled={!canEdit}
                  onChange={(e) => setEmailAttribute(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-xs font-medium text-muted">
                  {t("ce.ldapSso.firstNameAttrLabel", { defaultValue: "First Name Attr" })}
                </span>
                <Input
                  id="ce-ldap-first-attr"
                  aria-label={t("ce.ldapSso.firstNameAttrLabel", {
                    defaultValue: "First Name Attr"
                  })}
                  value={firstNameAttribute}
                  disabled={!canEdit}
                  onChange={(e) => setFirstNameAttribute(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-xs font-medium text-muted">
                  {t("ce.ldapSso.lastNameAttrLabel", { defaultValue: "Last Name Attr" })}
                </span>
                <Input
                  id="ce-ldap-last-attr"
                  aria-label={t("ce.ldapSso.lastNameAttrLabel", {
                    defaultValue: "Last Name Attr"
                  })}
                  value={lastNameAttribute}
                  disabled={!canEdit}
                  onChange={(e) => setLastNameAttribute(e.target.value)}
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              <div className="flex flex-col gap-1">
                <span className="text-xs font-medium text-muted">
                  {t("ce.ldapSso.groupSearchBaseLabel", {
                    defaultValue: "Group Search Base (optional)"
                  })}
                </span>
                <Input
                  id="ce-ldap-group-base"
                  aria-label={t("ce.ldapSso.groupSearchBaseAria", {
                    defaultValue: "Group Search Base"
                  })}
                  data-testid="ce-ldap-group-base-input"
                  placeholder="ou=groups,dc=example,dc=com"
                  value={groupSearchBase}
                  disabled={!canEdit}
                  onChange={(e) => setGroupSearchBase(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-xs font-medium text-muted">
                  {t("ce.ldapSso.groupSearchFilterLabel", { defaultValue: "Group Search Filter" })}
                </span>
                <Input
                  id="ce-ldap-group-filter"
                  aria-label={t("ce.ldapSso.groupSearchFilterLabel", {
                    defaultValue: "Group Search Filter"
                  })}
                  value={groupSearchFilter}
                  disabled={!canEdit}
                  onChange={(e) => setGroupSearchFilter(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-xs font-medium text-muted">
                  {t("ce.ldapSso.groupNameAttrLabel", { defaultValue: "Group Name Attr" })}
                </span>
                <Input
                  id="ce-ldap-group-attr"
                  aria-label={t("ce.ldapSso.groupNameAttrLabel", {
                    defaultValue: "Group Name Attr"
                  })}
                  value={groupNameAttribute}
                  disabled={!canEdit}
                  onChange={(e) => setGroupNameAttribute(e.target.value)}
                />
              </div>
            </div>

            <div className="flex flex-col gap-1">
              <span className="text-xs font-medium text-muted">
                {t("ce.ldapSso.caCertLabel", {
                  defaultValue: "CA Certificate (PEM, optional for LDAPS)"
                })}
              </span>
              <textarea
                id="ce-ldap-ca-cert"
                aria-label={t("ce.ldapSso.caCertAria", { defaultValue: "CA Certificate" })}
                rows={3}
                className="w-full rounded-md border border-border bg-transparent px-3 py-2 font-mono text-xs"
                placeholder="-----BEGIN CERTIFICATE-----"
                value={caCert}
                disabled={!canEdit}
                onChange={(e) => setCaCert(e.target.value)}
              />
            </div>

            {testBanner && (
              <Alert
                variant={testBanner.kind === "success" ? "success" : "danger"}
                data-testid="ce-ldap-test-result"
              >
                <AlertTitle>
                  {testBanner.kind === "success"
                    ? t("ce.ldapSso.testBannerPassed", { defaultValue: "Connection Test Passed" })
                    : t("ce.ldapSso.testBannerFailed", { defaultValue: "Connection Test Failed" })}
                </AlertTitle>
                <AlertDescription>{testBanner.text}</AlertDescription>
              </Alert>
            )}

            <div className="flex flex-wrap items-center gap-2 pt-2">
              <Button
                type="button"
                variant="outline"
                data-testid="ce-ldap-test-btn"
                isDisabled={!canEdit || !url.trim() || !bindDN.trim() || !searchBase.trim()}
                isPending={testConnection.isPending}
                onClick={handleTestConnection}
              >
                {t("ce.ldapSso.testButton", { defaultValue: "Test Connection" })}
              </Button>
              <Button
                type="button"
                variant="project"
                data-testid="ce-ldap-save-btn"
                isDisabled={!canEdit || !url.trim() || !bindDN.trim() || !searchBase.trim()}
                isPending={upsertConfig.isPending}
                onClick={handleSave}
              >
                {t("ce.ldapSso.saveButton", { defaultValue: "Save LDAP Configuration" })}
              </Button>
              {config && (
                <Button
                  type="button"
                  variant="danger"
                  data-testid="ce-ldap-delete-btn"
                  isDisabled={!canDelete}
                  isPending={deleteConfig.isPending}
                  onClick={handleDelete}
                >
                  {t("ce.ldapSso.deleteButton", { defaultValue: "Delete Configuration" })}
                </Button>
              )}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
};
