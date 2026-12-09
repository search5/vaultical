import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { apiRequest } from "@app/config/request";

export type TCeLdapConfig = {
  id: string;
  orgId: string;
  isActive: boolean;
  url: string;
  bindDN: string;
  hasBindPass: boolean;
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
  createdAt: string;
  updatedAt: string;
};

export type TCeLdapUpsertInput = {
  isActive: boolean;
  url: string;
  bindDN: string;
  bindPass?: string;
  searchBase: string;
  searchFilter: string;
  uniqueUserAttribute: string;
  emailAttribute: string;
  firstNameAttribute: string;
  lastNameAttribute: string;
  groupSearchBase?: string | null;
  groupSearchFilter: string;
  groupNameAttribute: string;
  caCert?: string | null;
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
};

export type TCeLdapTestConnectionInput = {
  url: string;
  bindDN: string;
  bindPass?: string;
  searchBase: string;
  caCert?: string | null;
  tlsRejectUnauthorized: boolean;
};

export type TCeLdapTestConnectionResult = {
  ok: true;
  latencyMs: number;
  sampleEntryCount: number;
};

export const ceLdapSsoKeys = {
  config: () => ["ce-ldap-sso-config"] as const
};

export const useGetCeLdapConfig = () =>
  useQuery({
    queryKey: ceLdapSsoKeys.config(),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ config: TCeLdapConfig | null }>(
        "/api/v1/ce/sso/ldap/config"
      );
      return data.config;
    }
  });

export const useUpsertCeLdapConfig = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (payload: TCeLdapUpsertInput) => {
      const { data } = await apiRequest.put<{ config: TCeLdapConfig }>(
        "/api/v1/ce/sso/ldap/config",
        payload
      );
      return data.config;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ceLdapSsoKeys.config() });
    }
  });
};

export const useDeleteCeLdapConfig = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async () => {
      const { data } = await apiRequest.delete<{ deleted: boolean }>(
        "/api/v1/ce/sso/ldap/config"
      );
      return data;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ceLdapSsoKeys.config() });
    }
  });
};

export const useTestCeLdapConnection = () =>
  useMutation({
    mutationFn: async (payload: TCeLdapTestConnectionInput) => {
      const { data } = await apiRequest.post<TCeLdapTestConnectionResult>(
        "/api/v1/ce/sso/ldap/config/test-connection",
        payload
      );
      return data;
    }
  });

export const resolveCeLdapSso = async (
  orgSlug: string
): Promise<{ enabled: boolean; organizationSlug: string }> => {
  const { data } = await apiRequest.get<{ enabled: boolean; organizationSlug: string }>(
    "/api/v1/ce/sso/ldap/resolve",
    { params: { orgSlug } }
  );
  return data;
};

export const loginWithCeLdap = async (payload: {
  organizationSlug: string;
  username: string;
  password: string;
}): Promise<{
  nextUrl: string;
  token: string;
  organizationId: string;
  user: {
    id: string;
    email: string | null;
    firstName: string | null;
    lastName: string | null;
  };
}> => {
  const { data } = await apiRequest.post("/api/v1/ce/sso/ldap/login", payload);
  return data;
};
