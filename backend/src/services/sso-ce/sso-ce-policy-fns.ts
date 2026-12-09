import { BadRequestError } from "@app/lib/errors";

export const normalizeEnforceSsoFlag = ({
  enforceSso,
  isActive,
  isConfigComplete,
  providerLabel
}: {
  enforceSso: boolean;
  isActive: boolean;
  isConfigComplete: boolean;
  providerLabel: string;
}): boolean => {
  if (!isActive) return false;
  if (enforceSso && !isConfigComplete) {
    throw new BadRequestError({
      message: `Cannot enable Enforce SSO for ${providerLabel} before required configuration fields are complete.`
    });
  }
  return Boolean(enforceSso);
};

export const parseSamlIdpMetadataXml = (
  xml: string
): { entryPoint: string; idpIssuer: string; idpCert: string } => {
  const trimmed = xml.trim();
  if (!trimmed || !trimmed.includes("EntityDescriptor")) {
    throw new BadRequestError({ message: "Invalid SAML IdP Metadata XML: missing EntityDescriptor." });
  }

  const issuerMatch = trimmed.match(/entityID\s*=\s*["']([^"']+)["']/i);
  const ssoLocationMatch =
    trimmed.match(
      /<(?:[a-z0-9_-]+:)?SingleSignOnService[^>]*HTTP-Redirect[^>]*Location\s*=\s*["']([^"']+)["']/i
    ) ||
    trimmed.match(
      /<(?:[a-z0-9_-]+:)?SingleSignOnService[^>]*Location\s*=\s*["']([^"']+)["'][^>]*HTTP-Redirect/i
    ) ||
    trimmed.match(/<(?:[a-z0-9_-]+:)?SingleSignOnService[^>]*Location\s*=\s*["']([^"']+)["']/i);
  const certMatch = trimmed.match(
    /<(?:[a-z0-9_-]+:)?X509Certificate[^>]*>([\s\S]*?)<\/(?:[a-z0-9_-]+:)?X509Certificate>/i
  );

  if (!issuerMatch || !ssoLocationMatch || !certMatch) {
    throw new BadRequestError({
      message: "SAML IdP Metadata XML must contain entityID, SingleSignOnService Location, and X509Certificate."
    });
  }

  const rawCert = certMatch[1].replace(/\s+/g, "");
  const wrapped = rawCert.match(/.{1,64}/g)?.join("\n") ?? rawCert;
  const idpCert = `-----BEGIN CERTIFICATE-----\n${wrapped}\n-----END CERTIFICATE-----`;

  return {
    idpIssuer: issuerMatch[1].trim(),
    entryPoint: ssoLocationMatch[1].trim(),
    idpCert
  };
};

export const buildScimInvalidFilterError = (filter: string) => ({
  schemas: ["urn:ietf:params:scim:api:messages:2.0:Error"],
  status: "400",
  scimType: "invalidFilter",
  detail: `Unsupported or invalid SCIM filter expression: '${filter}'.`
});
