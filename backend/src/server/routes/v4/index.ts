import { registerAccessControlCeV4Router } from "../ce/access-control-ce-router";
import { registerSecretAccessCeV4Router } from "../ce/secret-access-ce-router";
import { registerPamApprovalCeV4Router } from "../ce/pam-approval-ce-router";
import { registerSecretChangeCeV4Router } from "../ce/secret-change-ce-router";
import { registerLdapSsoCeV4Router } from "../ce/ldap-sso-ce-router";
import { registerOAuth2SsoCeV4Router } from "../ce/oauth2-sso-ce-router";
import { registerAgentVaultApprovalCeV4Router } from "../ce/agent-vault-approval-ce-router";
import { registerAgentVaultCeV4Router } from "../ce/agent-vault-ce-router";
import { registerPamCeV4Router } from "../ce/pam-ce-router";
import { registerSamlSsoCeV4Router } from "../ce/saml-sso-ce-router";
import { registerScimCeV4Router } from "../ce/scim-ce-router";
import { registerSecretVersionCeV4Router } from "../ce/secret-version-ce-router";
import { registerSecretRouter } from "./secret-router";

export const registerV4Routes = async (server: FastifyZodProvider) => {
  await server.register(registerSecretRouter, { prefix: "/secrets" });
  await server.register(registerSecretVersionCeV4Router, { prefix: "/ce" });
  await server.register(registerAccessControlCeV4Router, { prefix: "/ce/access-control" });
  await server.register(registerSecretAccessCeV4Router, { prefix: "/ce/secret-access" });
  await server.register(registerSecretChangeCeV4Router, { prefix: "/ce/secret-change" });
  await server.register(registerPamApprovalCeV4Router, { prefix: "/ce/pam-approval" });
  await server.register(registerOAuth2SsoCeV4Router, { prefix: "/ce/sso/oauth2" });
  await server.register(registerSamlSsoCeV4Router, { prefix: "/ce/sso/saml" });
  await server.register(registerLdapSsoCeV4Router, { prefix: "/ce/sso/ldap" });
  await server.register(registerScimCeV4Router, { prefix: "/ce/scim" });
  await server.register(registerPamCeV4Router, { prefix: "/ce/pam" });
  await server.register(registerAgentVaultCeV4Router, { prefix: "/ce/agent-vault" });
  await server.register(registerAgentVaultApprovalCeV4Router, { prefix: "/ce/agent-vault-approval" });
};
