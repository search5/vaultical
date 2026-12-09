import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { apiRequest } from "@app/config/request";

export type TCeOAuth2ProtocolMode = "oidc" | "oauth2";
export type TCeOAuth2ConfigurationType = "discovery" | "custom";

export type TCeOAuth2Config = {
  id: string;
  orgId: string;
  protocolMode: TCeOAuth2ProtocolMode;
  configurationType: TCeOAuth2ConfigurationType;
  isActive: boolean;
  displayName: string;
  discoveryUrl: string | null;
  issuer: string | null;
  authorizationEndpoint: string | null;
  tokenEndpoint: string | null;
  userinfoEndpoint: string | null;
  jwksUri: string | null;
  clientId: string;
  hasClientSecret: boolean;
  scopes: string;
  emailClaim: string;
  nameClaim: string;
  groupsClaim: string;
  allowedEmailDomains: string | null;
  manageGroupMemberships: boolean;
  usePkce: boolean;
  enforceSso?: boolean;
  autoProvisionUsers?: boolean;
  pruneRemovedGroupMemberships?: boolean;
  createdAt: string;
  updatedAt: string;
};

export type TCeOAuth2UpsertInput = {
  protocolMode: TCeOAuth2ProtocolMode;
  configurationType: TCeOAuth2ConfigurationType;
  isActive: boolean;
  displayName: string;
  discoveryUrl?: string | null;
  issuer?: string | null;
  authorizationEndpoint?: string | null;
  tokenEndpoint?: string | null;
  userinfoEndpoint?: string | null;
  jwksUri?: string | null;
  clientId: string;
  clientSecret?: string | null;
  scopes: string;
  emailClaim: string;
  nameClaim: string;
  groupsClaim: string;
  allowedEmailDomains?: string | null;
  manageGroupMemberships: boolean;
  usePkce: boolean;
  enforceSso?: boolean;
  autoProvisionUsers?: boolean;
  pruneRemovedGroupMemberships?: boolean;
};

export type TCeOAuth2DiscoveryResult = {
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  userinfoEndpoint: string | null;
  jwksUri: string;
};

export const ceOAuth2SsoKeys = {
  config: () => ["ce-oauth2-sso-config"] as const
};

export const useGetCeOAuth2Config = () =>
  useQuery({
    queryKey: ceOAuth2SsoKeys.config(),
    queryFn: async () => {
      const { data } = await apiRequest.get<{ config: TCeOAuth2Config | null }>(
        "/api/v1/ce/sso/oauth2/config"
      );
      return data.config;
    }
  });

export const useUpsertCeOAuth2Config = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (payload: TCeOAuth2UpsertInput) => {
      const { data } = await apiRequest.put<{ config: TCeOAuth2Config }>(
        "/api/v1/ce/sso/oauth2/config",
        payload
      );
      return data.config;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ceOAuth2SsoKeys.config() });
    }
  });
};

export const useDeleteCeOAuth2Config = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async () => {
      const { data } = await apiRequest.delete<{ deleted: boolean }>(
        "/api/v1/ce/sso/oauth2/config"
      );
      return data;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ceOAuth2SsoKeys.config() });
    }
  });
};

export const useTestCeOAuth2Discovery = () =>
  useMutation({
    mutationFn: async ({ discoveryUrl }: { discoveryUrl: string }) => {
      const { data } = await apiRequest.post<TCeOAuth2DiscoveryResult>(
        "/api/v1/ce/sso/oauth2/config/test-discovery",
        { discoveryUrl }
      );
      return data;
    }
  });
