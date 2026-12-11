import { TDbClient } from "@app/db";
import { DatabaseError } from "@app/lib/errors";

export type TSamlCertificateAlertDALFactory = ReturnType<typeof samlCertificateAlertDALFactory>;

export type TSamlCertificateRef = {
  id: string;
  displayName: string;
  certNotAfter: Date;
};

export type TFindExpiringSamlCertificatesInput = {
  orgId: string;
  alertBeforeInterval: string;
  leadInterval: string;
  asOf: Date;
};

export const samlCertificateAlertDALFactory = (db: TDbClient) => {
  const findExpiringCertificates = async ({
    orgId,
    alertBeforeInterval,
    leadInterval,
    asOf
  }: TFindExpiringSamlCertificatesInput): Promise<TSamlCertificateRef[]> => {
    try {
      return (await db
        .replicaNode()("ce_saml_configs")
        .where({ orgId, isActive: true })
        .whereNotNull("certNotAfter")
        .whereRaw(`"certNotAfter" <= ?::timestamptz + ?::interval + ?::interval`, [
          asOf,
          alertBeforeInterval,
          leadInterval
        ])
        .select("id", "displayName", "certNotAfter")
        .orderBy("certNotAfter", "asc")) as TSamlCertificateRef[];
    } catch (error) {
      throw new DatabaseError({ error, name: "SamlCertificateAlert: findExpiringCertificates" });
    }
  };

  return { findExpiringCertificates };
};
