import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Alert } from "@infisical/cipher/ui/alert";
import { Button } from "@infisical/cipher/ui/button";
import { Field } from "@infisical/cipher/ui/field";
import { Input } from "@infisical/cipher/ui/input";
import { Stack } from "@infisical/cipher/ui/layout";
import { toast } from "@infisical/cipher/ui/sonner";
import { useNavigate, useSearch } from "@tanstack/react-router";

import { useServerConfig } from "@app/context";
import { LoginMethod } from "@app/hooks/api/admin/types";
import { loginLDAPRedirect } from "@app/hooks/api/auth/queries";
import { loginWithCeLdap, resolveCeLdapSso } from "@app/hooks/api/ldapSsoCe";
import { getLastLoginOrganizationSlug, useLastLogin } from "@app/hooks/useLastLogin";

import { v4Path } from "../../links";
import { AuthPage } from "../components/AuthPage";
import { PasswordInput } from "../components/PasswordInput";
import { ProviderMark } from "../components/ProviderButton";
import { useAuthPreview } from "../preview";

const LOGIN_ERROR = "Login unsuccessful. Double-check your credentials and try again.";

export const LdapLoginPage = () => {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const preview = useAuthPreview();
  const { config } = useServerConfig();
  const { lastLogin, saveLastLogin } = useLastLogin();
  const {
    callback_port: callbackPort,
    is_admin_login: isAdminLogin,
    organizationSlug: passedOrgSlug,
    username: passedUsername
  } = useSearch({ from: "/v4/_v4-auth/login/ldap" });

  const [organizationSlug, setOrganizationSlug] = useState(
    config.defaultAuthOrgSlug || passedOrgSlug || getLastLoginOrganizationSlug(lastLogin) || ""
  );
  const [username, setUsername] = useState(passedUsername || "");
  const [password, setPassword] = useState("");
  let ldapReason: string | undefined;
  if (!organizationSlug.trim()) ldapReason = "Enter your organization slug first";
  else if (!username.trim()) ldapReason = "Enter your username first";
  else if (!password) ldapReason = "Enter your password first";
  const [ldapError, setLdapError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const handleSubmission = async (event: React.FormEvent) => {
    event.preventDefault();
    if (preview) return;
    setLdapError(null);
    setIsSubmitting(true);
    try {
      const trimmedSlug = organizationSlug.trim();
      const resolved = await resolveCeLdapSso(trimmedSlug).catch(() => ({
        enabled: false,
        organizationSlug: trimmedSlug
      }));

      if (resolved.enabled) {
        const result = await loginWithCeLdap({
          organizationSlug: trimmedSlug,
          username: username.trim(),
          password
        });
        saveLastLogin({ method: LoginMethod.LDAP, organizationSlug: trimmedSlug });
        toast.success("Successfully logged in");
        window.location.assign(result.nextUrl || v4Path("/login/select-organization"));
        return;
      }

      const { nextUrl } = await loginLDAPRedirect({
        organizationSlug: trimmedSlug,
        username,
        password,
        callbackPort
      });
      if (!nextUrl) {
        setLdapError(LOGIN_ERROR);
        toast.error(LOGIN_ERROR);
        return;
      }
      saveLastLogin({ method: LoginMethod.LDAP, organizationSlug: trimmedSlug });
      toast.success("Successfully logged in");
      window.open(nextUrl);
      window.close();
    } catch (err) {
      const axiosMsg = (err as { response?: { data?: { message?: string } } })?.response?.data
        ?.message;
      const msg = typeof axiosMsg === "string" && axiosMsg.trim() ? axiosMsg : LOGIN_ERROR;
      setLdapError(msg);
      toast.error(msg);
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <AuthPage
      variant="focused"
      pageTitle={t("ce.auth.ldapPageTitle", { defaultValue: "LDAP Login" })}
      title={t("ce.auth.ldapHeading", { defaultValue: "Log in with LDAP" })}
      titleAction={
        <Button
          type="button"
          variant="link"
          onClick={() => navigate({ to: isAdminLogin ? v4Path("/login/admin") : v4Path("/login") })}
        >
          {t("ce.auth.backToLogin", { defaultValue: "Back" })}
        </Button>
      }
    >
      <form onSubmit={handleSubmission}>
        <Stack gap={16}>
          {ldapError && (
            <Alert
              tone="bad"
              title={t("ce.auth.ldapSignInFailed", { defaultValue: "LDAP Sign-In Failed" })}
              data-testid="ce-ldap-error-banner"
            >
              {ldapError}
            </Alert>
          )}
          {!config.defaultAuthOrgSlug && !passedOrgSlug && (
            <Field label={t("ce.auth.orgSlugLabel", { defaultValue: "Organization slug" })}>
              <Input
                size="lg"
                value={organizationSlug}
                onChange={(event) => setOrganizationSlug(event.target.value)}
                required
              />
            </Field>
          )}
          <Field label={t("ce.auth.ldapUsernameLabel", { defaultValue: "Username" })}>
            <Input
              size="lg"
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              autoComplete="username"
              required
              readOnly={passedUsername !== undefined}
            />
          </Field>
          <Field label={t("ce.auth.ldapPasswordLabel", { defaultValue: "Password" })}>
            <PasswordInput
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              autoComplete="current-password"
              required
            />
          </Field>
          <Button
            type="submit"
            variant="accent"
            size="lg"
            className="w-full"
            disabled={isSubmitting}
            disabledReason={ldapReason}
          >
            <ProviderMark provider="ldap" />
            {t("ce.auth.continueWithLdap", { defaultValue: "Continue with LDAP" })}
          </Button>
        </Stack>
      </form>
    </AuthPage>
  );
};
