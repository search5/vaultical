import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { apiRequest } from "@app/config/request";

export type TCeSamlConfig = {
  id: string;
  orgId: string;
  isActive: boolean;
  displayName: string;
  entryPoint: string;
  issuer: string;
  idpIssuer: string | null;
  hasIdpCert: boolean;
  certFingerprint: string | null;
  certNotAfter: string | null;
  emailAttribute: string;
  firstNameAttribute: string;
  lastNameAttribute: string;
  groupsAttribute: string;
  allowedEmailDomains: string | null;
  manageGroupMemberships: boolean;
  allowIdpInitiated: boolean;
  wantAssertionsSigned: boolean;
  enforceSso?: boolean;
  autoProvisionUsers?: boolean;
  pruneRemovedGroupMemberships?: boolean;
  createdAt: string;
  updatedAt: string;
};

export type TCeSamlUpsertInput = {
  isActive: boolean;
  displayName: string;
  entryPoint: string;
  issuer: string;
  idpIssuer?: string | null;
  idpCert?: string | null;
  emailAttribute: string;
  firstNameAttribute: string;
  lastNameAttribute: string;
  groupsAttribute: string;
  allowedEmailDomains?: string | null;
  manageGroupMemberships: boolean;
  allowIdpInitiated: boolean;
  wantAssertionsSigned: boolean;
  enforceSso?: boolean;
  autoProvisionUsers?: boolean;
  pruneRemovedGroupMemberships?: boolean;
};

export const ceSamlSsoKeys = {
  config: () => ["ce-saml-sso-config"] as const
};

export const useGetCeSamlConfig = () =>
  useQuery({
    queryKey: ceSamlSsoKeys.config(),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ config: TCeSamlConfig | null }>(
        "/api/v1/ce/sso/saml/config"
      );
      return data.config;
    }
  });

export const useUpsertCeSamlConfig = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (payload: TCeSamlUpsertInput) => {
      const { data } = await apiRequest.put<{ config: TCeSamlConfig }>(
        "/api/v1/ce/sso/saml/config",
        payload
      );
      return data.config;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ceSamlSsoKeys.config() });
    }
  });
};

export const useDeleteCeSamlConfig = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async () => {
      const { data } = await apiRequest.delete<{ deleted: boolean }>(
        "/api/v1/ce/sso/saml/config"
      );
      return data;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ceSamlSsoKeys.config() });
    }
  });
};
