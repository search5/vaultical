export type TCeLdapConfigRow = {
  id: string;
  orgId: string;
  isActive: boolean;
  url: string;
  bindDN: string;
  encryptedBindPass: Buffer;
  searchBase: string;
  searchFilter: string;
  uniqueUserAttribute: string;
  emailAttribute: string;
  firstNameAttribute: string;
  lastNameAttribute: string;
  groupSearchBase: string | null;
  groupSearchFilter: string;
  groupNameAttribute: string;
  caCert: string | null;
  tlsRejectUnauthorized: boolean;
  allowedEmailDomains: string[];
  autoProvisionUsers: boolean;
  manageGroupMemberships: boolean;
  useStartTls?: boolean;
  enforceSso?: boolean;
  resolveNestedGroups?: boolean;
  pruneRemovedGroupMemberships?: boolean;
  periodicSyncEnabled?: boolean;
  syncIntervalMinutes?: number;
  createdAt: Date;
  updatedAt: Date;
};

export type TCeLdapConfigPublic = Omit<TCeLdapConfigRow, "encryptedBindPass"> & {
  hasBindPass: boolean;
};

export type TCeLdapConfigUpsertInput = {
  isActive: boolean;
  url: string;
  bindDN: string;
  bindPass?: string;
  searchBase: string;
  searchFilter?: string;
  uniqueUserAttribute?: string;
  emailAttribute?: string;
  firstNameAttribute?: string;
  lastNameAttribute?: string;
  groupSearchBase?: string | null;
  groupSearchFilter?: string;
  groupNameAttribute?: string;
  caCert?: string | null;
  tlsRejectUnauthorized?: boolean;
  allowedEmailDomains?: string[];
  autoProvisionUsers?: boolean;
  manageGroupMemberships?: boolean;
  useStartTls?: boolean;
  enforceSso?: boolean;
  resolveNestedGroups?: boolean;
  pruneRemovedGroupMemberships?: boolean;
  periodicSyncEnabled?: boolean;
  syncIntervalMinutes?: number;
};

export type TCeLdapTestConnectionInput = {
  url: string;
  bindDN: string;
  bindPass?: string;
  searchBase: string;
  caCert?: string | null;
  tlsRejectUnauthorized?: boolean;
};

export type TLdapSearchEntry = {
  dn: string;
  attributes: Record<string, string | string[]>;
};

export type TLdapClientConnectionOptions = {
  url: string;
  caCert?: string | null;
  tlsRejectUnauthorized?: boolean;
  connectTimeoutMs?: number;
  timeoutMs?: number;
};

export type TLdapClientSession = {
  bind: (dn: string, password: string) => Promise<void>;
  search: (
    base: string,
    options: {
      scope: "sub" | "one" | "base";
      filter: string;
      attributes?: string[];
      sizeLimit?: number;
    }
  ) => Promise<TLdapSearchEntry[]>;
  close: () => Promise<void>;
};

export type TLdapClientAdapter = {
  connect: (options: TLdapClientConnectionOptions) => Promise<TLdapClientSession>;
};
