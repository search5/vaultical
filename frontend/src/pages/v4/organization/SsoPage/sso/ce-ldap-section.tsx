import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Alert } from "@infisical/cipher/ui/alert";
import { Badge } from "@infisical/cipher/ui/badge";
import { Button } from "@infisical/cipher/ui/button";
import { Field } from "@infisical/cipher/ui/field";
import { Input } from "@infisical/cipher/ui/input";
import { Stack } from "@infisical/cipher/ui/layout";
import { SettingsCard } from "@infisical/cipher/ui/settings-card";
import { toast } from "@infisical/cipher/ui/sonner";
import { Textarea } from "@infisical/cipher/ui/textarea";

import { OrgPermissionSsoActions, OrgPermissionSubjects } from "@app/context";

import { useOrgPermission } from "../../../access/permissions";
import { useV4Adapter } from "../../../data/adapters";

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
  const sso = useV4Adapter("sso");
  const { permission } = useOrgPermission();
  const canEdit = permission.can(OrgPermissionSsoActions.Edit, OrgPermissionSubjects.Sso);
  const canDelete = permission.can(OrgPermissionSsoActions.Delete, OrgPermissionSubjects.Sso);

  const { data: config, isPending } = sso.useCeLdapConfig();
  const upsertConfig = sso.useUpsertCeLdapConfig();
  const deleteConfig = sso.useDeleteCeLdapConfig();
  const testConnection = sso.useTestCeLdapConnection();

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
      toast.success(t("ce.ldapSso.saved", { defaultValue: "CE LDAP SSO configuration saved." }));
    } catch (err) {
      toast.error(
        extractErrorMessage(
          err,
          t("ce.ldapSso.saveFailed", { defaultValue: "Failed to save CE LDAP SSO configuration." })
        )
      );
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
      toast.success(text);
    } catch (err) {
      const text = extractErrorMessage(
        err,
        t("ce.ldapSso.testFailed", { defaultValue: "LDAP connection test failed." })
      );
      setTestBanner({ kind: "error", text });
      toast.error(text);
    }
  };

  const handleDelete = async () => {
    try {
      await deleteConfig.mutateAsync(undefined);
      setTestBanner(null);
      toast.success(t("ce.ldapSso.deleted", { defaultValue: "CE LDAP SSO configuration deleted." }));
    } catch (err) {
      toast.error(
        extractErrorMessage(
          err,
          t("ce.ldapSso.deleteFailed", {
            defaultValue: "Failed to delete CE LDAP SSO configuration."
          })
        )
      );
    }
  };

  let statusLabel = t("ce.common.notConfigured", { defaultValue: "Not configured" });
  let statusTone: "ok" | undefined;
  if (config) {
    statusLabel = config.isActive
      ? t("ce.common.active", { defaultValue: "Active" })
      : t("ce.common.inactive", { defaultValue: "Inactive" });
    statusTone = config.isActive ? "ok" : undefined;
  }

  return (
    <SettingsCard
      title={t("ce.ldapSso.title", { defaultValue: "CE LDAP SSO" })}
      description={t("ce.ldapSso.description", {
        defaultValue:
          "Connect an LDAPv3 or Active Directory server for organization sign-in and optional CE group synchronization."
      })}
      badges={
        <Badge tone={statusTone} data-testid="ce-ldap-status-badge">
          {statusLabel}
        </Badge>
      }
      data-testid="ce-ldap-sso-section"
    >
      {isPending ? (
        <div>{t("ce.ldapSso.loading", { defaultValue: "Loading LDAP configuration..." })}</div>
      ) : (
        <Stack gap={16}>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 16 }}>
            <label htmlFor="v4-ce-ldap-active">
              <input
                id="v4-ce-ldap-active"
                type="checkbox"
                checked={isActive}
                disabled={!canEdit}
                onChange={(e) => setIsActive(e.target.checked)}
              />{" "}
              {t("ce.ldapSso.enableLabel", { defaultValue: "Enable CE LDAP SSO" })}
            </label>
            <label htmlFor="v4-ce-ldap-auto-provision">
              <input
                id="v4-ce-ldap-auto-provision"
                type="checkbox"
                checked={autoProvisionUsers}
                disabled={!canEdit}
                onChange={(e) => setAutoProvisionUsers(e.target.checked)}
              />{" "}
              {t("ce.ldapSso.autoProvisionLabel", {
                defaultValue: "Auto-provision users on first login"
              })}
            </label>
            <label htmlFor="v4-ce-ldap-manage-groups">
              <input
                id="v4-ce-ldap-manage-groups"
                type="checkbox"
                checked={manageGroupMemberships}
                disabled={!canEdit}
                onChange={(e) => setManageGroupMemberships(e.target.checked)}
              />{" "}
              {t("ce.ldapSso.manageGroupsLabel", {
                defaultValue: "Sync LDAP groups to CE Groups"
              })}
            </label>
            <label htmlFor="v4-ce-ldap-tls-verify">
              <input
                id="v4-ce-ldap-tls-verify"
                type="checkbox"
                checked={tlsRejectUnauthorized}
                disabled={!canEdit}
                onChange={(e) => setTlsRejectUnauthorized(e.target.checked)}
              />{" "}
              {t("ce.ldapSso.verifyTlsLabel", { defaultValue: "Verify TLS certificate" })}
            </label>
            <label htmlFor="v4-ce-ldap-starttls">
              <input
                id="v4-ce-ldap-starttls"
                type="checkbox"
                checked={useStartTls}
                disabled={!canEdit}
                onChange={(e) => setUseStartTls(e.target.checked)}
              />{" "}
              {t("ce.ldapSso.useStartTlsLabel", { defaultValue: "Use StartTLS" })}
            </label>
            <label htmlFor="v4-ce-ldap-nested">
              <input
                id="v4-ce-ldap-nested"
                type="checkbox"
                checked={resolveNestedGroups}
                disabled={!canEdit}
                onChange={(e) => setResolveNestedGroups(e.target.checked)}
              />{" "}
              {t("ce.ldapSso.resolveNestedGroupsLabel", { defaultValue: "Resolve Nested Groups (AD)" })}
            </label>
            <label htmlFor="v4-ce-ldap-periodic">
              <input
                id="v4-ce-ldap-periodic"
                type="checkbox"
                checked={periodicSyncEnabled}
                disabled={!canEdit}
                onChange={(e) => setPeriodicSyncEnabled(e.target.checked)}
              />{" "}
              {t("ce.ldapSso.periodicSyncLabel", { defaultValue: "Periodic Group Sync" })}
            </label>
            <label htmlFor="v4-ce-ldap-enforce">
              <input
                id="v4-ce-ldap-enforce"
                type="checkbox"
                checked={enforceSso}
                disabled={!canEdit}
                onChange={(e) => setEnforceSso(e.target.checked)}
              />{" "}
              {t("ce.sso.enforceSsoLabel", { defaultValue: "Enforce SSO (Lockout-safe)" })}
            </label>
          </div>

          <Field label={t("ce.ldapSso.urlLabel", { defaultValue: "LDAP URL" })}>
            <Input
              data-testid="ce-ldap-url-input"
              placeholder="ldap://ldap.example.com:389"
              value={url}
              disabled={!canEdit}
              onChange={(e) => setUrl(e.target.value)}
            />
          </Field>

          <Field label={t("ce.ldapSso.bindDnLabel", { defaultValue: "Bind DN" })}>
            <Input
              data-testid="ce-ldap-bind-dn-input"
              placeholder="cn=readonly,dc=example,dc=com"
              value={bindDN}
              disabled={!canEdit}
              onChange={(e) => setBindDN(e.target.value)}
            />
          </Field>

          <Field
            label={
              config?.hasBindPass
                ? t("ce.ldapSso.bindPasswordStoredLabel", {
                    defaultValue: "Bind Password (saved — leave blank to keep)"
                  })
                : t("ce.ldapSso.bindPasswordLabel", { defaultValue: "Bind Password" })
            }
          >
            <Input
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
          </Field>

          <Field label={t("ce.ldapSso.searchBaseLabel", { defaultValue: "User Search Base" })}>
            <Input
              data-testid="ce-ldap-search-base-input"
              placeholder="ou=users,dc=example,dc=com"
              value={searchBase}
              disabled={!canEdit}
              onChange={(e) => setSearchBase(e.target.value)}
            />
          </Field>

          <Field
            label={t("ce.ldapSso.searchFilterLabel", { defaultValue: "User Search Filter" })}
          >
            <Input
              data-testid="ce-ldap-search-filter-input"
              value={searchFilter}
              disabled={!canEdit}
              onChange={(e) => setSearchFilter(e.target.value)}
            />
          </Field>

          <Field
            label={t("ce.ldapSso.allowedDomainsLabel", {
              defaultValue: "Allowed Email Domains (comma-separated, optional)"
            })}
          >
            <Input
              data-testid="ce-ldap-allowed-domains-input"
              placeholder="example.com, corp.local"
              value={allowedEmailDomains}
              disabled={!canEdit}
              onChange={(e) => setAllowedEmailDomains(e.target.value)}
            />
          </Field>

          <div style={{ display: "grid", gridTemplateColumns: "repeat(4, minmax(0, 1fr))", gap: 12 }}>
            <Field
              label={t("ce.ldapSso.uniqueUserAttrLabel", { defaultValue: "Unique User Attr" })}
            >
              <Input
                value={uniqueUserAttribute}
                disabled={!canEdit}
                onChange={(e) => setUniqueUserAttribute(e.target.value)}
              />
            </Field>
            <Field label={t("ce.ldapSso.emailAttrLabel", { defaultValue: "Email Attr" })}>
              <Input
                value={emailAttribute}
                disabled={!canEdit}
                onChange={(e) => setEmailAttribute(e.target.value)}
              />
            </Field>
            <Field
              label={t("ce.ldapSso.firstNameAttrLabel", { defaultValue: "First Name Attr" })}
            >
              <Input
                value={firstNameAttribute}
                disabled={!canEdit}
                onChange={(e) => setFirstNameAttribute(e.target.value)}
              />
            </Field>
            <Field label={t("ce.ldapSso.lastNameAttrLabel", { defaultValue: "Last Name Attr" })}>
              <Input
                value={lastNameAttribute}
                disabled={!canEdit}
                onChange={(e) => setLastNameAttribute(e.target.value)}
              />
            </Field>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "repeat(3, minmax(0, 1fr))", gap: 12 }}>
            <Field
              label={t("ce.ldapSso.groupSearchBaseLabel", {
                defaultValue: "Group Search Base (optional)"
              })}
            >
              <Input
                data-testid="ce-ldap-group-base-input"
                placeholder="ou=groups,dc=example,dc=com"
                value={groupSearchBase}
                disabled={!canEdit}
                onChange={(e) => setGroupSearchBase(e.target.value)}
              />
            </Field>
            <Field
              label={t("ce.ldapSso.groupSearchFilterLabel", {
                defaultValue: "Group Search Filter"
              })}
            >
              <Input
                value={groupSearchFilter}
                disabled={!canEdit}
                onChange={(e) => setGroupSearchFilter(e.target.value)}
              />
            </Field>
            <Field label={t("ce.ldapSso.groupNameAttrLabel", { defaultValue: "Group Name Attr" })}>
              <Input
                value={groupNameAttribute}
                disabled={!canEdit}
                onChange={(e) => setGroupNameAttribute(e.target.value)}
              />
            </Field>
          </div>

          <Field
            label={t("ce.ldapSso.caCertLabel", {
              defaultValue: "CA Certificate (PEM, optional for LDAPS)"
            })}
          >
            <Textarea
              rows={3}
              placeholder="-----BEGIN CERTIFICATE-----"
              value={caCert}
              disabled={!canEdit}
              onChange={(e) => setCaCert(e.target.value)}
            />
          </Field>

          {testBanner && (
            <Alert
              tone={testBanner.kind === "success" ? "ok" : "bad"}
              title={
                testBanner.kind === "success"
                  ? t("ce.ldapSso.testBannerPassed", { defaultValue: "Connection Test Passed" })
                  : t("ce.ldapSso.testBannerFailed", { defaultValue: "Connection Test Failed" })
              }
              data-testid="ce-ldap-test-result"
            >
              {testBanner.text}
            </Alert>
          )}

          <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
            <Button
              type="button"
              variant="outline"
              data-testid="ce-ldap-test-btn"
              disabled={
                !canEdit ||
                testConnection.isPending ||
                !url.trim() ||
                !bindDN.trim() ||
                !searchBase.trim()
              }
              onClick={handleTestConnection}
            >
              {t("ce.ldapSso.testButton", { defaultValue: "Test Connection" })}
            </Button>
            <Button
              type="button"
              variant="accent"
              data-testid="ce-ldap-save-btn"
              disabled={
                !canEdit ||
                upsertConfig.isPending ||
                !url.trim() ||
                !bindDN.trim() ||
                !searchBase.trim()
              }
              onClick={handleSave}
            >
              {t("ce.ldapSso.saveButton", { defaultValue: "Save LDAP Configuration" })}
            </Button>
            {config && (
              <Button
                type="button"
                variant="destructive"
                data-testid="ce-ldap-delete-btn"
                disabled={!canDelete || deleteConfig.isPending}
                onClick={handleDelete}
              >
                {t("ce.ldapSso.deleteButton", { defaultValue: "Delete Configuration" })}
              </Button>
            )}
          </div>
        </Stack>
      )}
    </SettingsCard>
  );
};
