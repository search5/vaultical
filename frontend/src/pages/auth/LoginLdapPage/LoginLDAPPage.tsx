import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate, useSearch } from "@tanstack/react-router";
import { ChevronLeft } from "lucide-react";

import { AuthPageLayout } from "@app/components/auth/AuthPageLayout";
import { AuthPagePanel } from "@app/components/auth/AuthPagePanel";
import { createNotification } from "@app/components/notifications";
import { PageTitle } from "@app/components/PageTitle";
import {
  Alert,
  AlertDescription,
  AlertTitle,
  Button,
  CardContent,
  CardHeader,
  CardTitle,
  IconButton,
  Input
} from "@app/components/v3";
import { useServerConfig } from "@app/context";
import { LoginMethod } from "@app/hooks/api/admin/types";
import { loginLDAPRedirect } from "@app/hooks/api/auth/queries";
import { loginWithCeLdap, resolveCeLdapSso } from "@app/hooks/api/ldapSsoCe";
import { getLastLoginOrganizationSlug, useLastLogin } from "@app/hooks/useLastLogin";

export const LoginLdapPage = () => {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const { config } = useServerConfig();
  const { lastLogin, saveLastLogin } = useLastLogin();
  const {
    callback_port: callbackPort,
    is_admin_login: isAdminLogin,
    organizationSlug: passedOrgSlug,
    username: passedUsername
  } = useSearch({ from: "/_restrict-login-signup/login/ldap" });

  const lastLoginSlug = getLastLoginOrganizationSlug(lastLogin) || "";

  const [organizationSlug, setOrganizationSlug] = useState(
    config.defaultAuthOrgSlug || passedOrgSlug || lastLoginSlug
  );
  const [username, setUsername] = useState(passedUsername || "");
  const [password, setPassword] = useState("");
  const [ldapError, setLdapError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const isFormValid = Boolean(organizationSlug.trim() && username.trim() && password);

  const handleBackToLogin = () => navigate({ to: isAdminLogin ? "/login/admin" : "/login" });

  const handleSubmission = async (e: React.FormEvent) => {
    e.preventDefault();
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
        createNotification({ text: "Successfully logged in", type: "success" });
        window.location.assign(result.nextUrl || "/login/select-organization");
        return;
      }

      const { nextUrl } = await loginLDAPRedirect({
        organizationSlug: trimmedSlug,
        username,
        password,
        callbackPort
      });

      if (!nextUrl) {
        const msg = "Login unsuccessful. Double-check your credentials and try again.";
        setLdapError(msg);
        createNotification({ text: msg, type: "error" });
        return;
      }

      saveLastLogin({ method: LoginMethod.LDAP, organizationSlug: trimmedSlug });

      createNotification({
        text: "Successfully logged in",
        type: "success"
      });

      window.open(nextUrl);
      window.close();
    } catch (err) {
      const axiosMsg = (err as { response?: { data?: { message?: string } } })?.response?.data
        ?.message;
      const msg =
        typeof axiosMsg === "string" && axiosMsg.trim()
          ? axiosMsg
          : "Login unsuccessful. Double-check your credentials and try again.";
      setLdapError(msg);
      createNotification({ text: msg, type: "error" });
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <AuthPageLayout variant="focused">
      <PageTitle title={t("login.title")} />
      <link rel="icon" href="/infisical.ico" />
      <meta property="og:image" content="/images/message.png" />
      <meta property="og:title" content={t("login.og-title") ?? ""} />
      <meta name="og:description" content={t("login.og-description") ?? ""} />
      <form onSubmit={handleSubmission} className="mx-auto w-full max-w-sm">
        <AuthPagePanel>
          <CardHeader className="mb-4 gap-4">
            <div className="flex items-center gap-1.5">
              <IconButton
                aria-label="Back to login"
                variant="ghost-muted"
                size="xs"
                className="-ml-2"
                onClick={handleBackToLogin}
              >
                <ChevronLeft />
              </IconButton>
              <CardTitle className="ml-0.5 bg-linear-to-b from-foreground-inverse to-foreground-soft bg-clip-text font-alliance text-2xl font-normal text-transparent">
                {t("ce.auth.ldapPageTitle", { defaultValue: "LDAP Login" })}
              </CardTitle>
            </div>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            {ldapError && (
              <Alert variant="danger" data-testid="ce-ldap-error-banner">
                <AlertTitle>{t("ce.auth.ldapSignInFailed", { defaultValue: "LDAP Sign-In Failed" })}</AlertTitle>
                <AlertDescription>{ldapError}</AlertDescription>
              </Alert>
            )}
            {!config.defaultAuthOrgSlug && !passedOrgSlug && (
              <Input
                variant="outlined"
                value={organizationSlug}
                onChange={(e) => setOrganizationSlug(e.target.value)}
                type="text"
                placeholder={t("ce.auth.orgSlugPlaceholder", {
                  defaultValue: "Enter your organization slug..."
                })}
                required
                className="h-10"
              />
            )}
            <Input
              variant="outlined"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              type="text"
              autoComplete="username"
              placeholder={t("ce.auth.ldapUsernamePlaceholder", {
                defaultValue: "Enter your LDAP username..."
              })}
              required
              disabled={passedUsername !== undefined}
              className="h-10"
            />
            <Input
              variant="outlined"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              type="password"
              placeholder={t("ce.auth.ldapPasswordPlaceholder", {
                defaultValue: "Enter your LDAP password..."
              })}
              required
              autoComplete="current-password"
              className="h-10"
            />
            <Button
              type="submit"
              variant="project"
              size="lg"
              isFullWidth
              isPending={isSubmitting}
              isDisabled={!isFormValid || isSubmitting}
            >
              {t("ce.auth.continueWithLdap", { defaultValue: "Continue with LDAP" })}
            </Button>
          </CardContent>
        </AuthPagePanel>
      </form>
    </AuthPageLayout>
  );
};
