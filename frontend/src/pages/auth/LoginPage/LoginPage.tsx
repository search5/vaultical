import { useTranslation } from "react-i18next";
import { Link } from "@tanstack/react-router";

import { AuthPageLayout } from "@app/components/auth/AuthPageLayout";
import { PageTitle } from "@app/components/PageTitle";
import { Alert, AlertDescription, AlertTitle } from "@app/components/v3";
import { useServerConfig } from "@app/context";
import { LoginMethod } from "@app/hooks/api/admin/types";

import { InitialStep } from "./components";

export const LoginPage = ({ isAdmin }: { isAdmin?: boolean }) => {
  const { t } = useTranslation();
  const { config } = useServerConfig();
  const ceSsoError =
    typeof window !== "undefined"
      ? new URLSearchParams(window.location.search).get("ceSsoError")
      : null;

  const shouldDisplayLoginMethod = (method: LoginMethod) =>
    isAdmin || !config.enabledLoginMethods || config.enabledLoginMethods.includes(method);

  return (
    <AuthPageLayout
      showFooter={false}
      bottomContent={
        shouldDisplayLoginMethod(LoginMethod.EMAIL) ? (
          <div className="text-xs text-label">
            Help me{" "}
            <Link
              to="/account-recovery"
              className="underline underline-offset-2 transition-colors duration-200 hover:text-foreground hover:decoration-project/45"
            >
              recover my account
            </Link>
          </div>
        ) : undefined
      }
    >
      <PageTitle title={isAdmin ? t("page-titles.admin-login") : t("login.title")} />
      <link rel="icon" href="/infisical.ico" />
      <meta property="og:image" content="/images/message.png" />
      <meta property="og:title" content={t("login.og-title") ?? ""} />
      <meta name="og:description" content={t("login.og-description") ?? ""} />
      {ceSsoError && (
        <Alert variant="danger" className="mb-4 max-w-sm" data-testid="ce-sso-error-banner">
          <AlertTitle>{t("ce.auth.ssoSignInFailed", { defaultValue: "SSO Sign-In Failed" })}</AlertTitle>
          <AlertDescription>{ceSsoError}</AlertDescription>
        </Alert>
      )}
      <InitialStep isAdmin={isAdmin} />
    </AuthPageLayout>
  );
};
