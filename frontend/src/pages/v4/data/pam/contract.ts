import type {
  TCePamAccessRequest,
  TCePamAccount,
  TCePamDiscoveredAsset,
  TCePamDiscoverySource,
  TCePamFolder,
  TCePamPosturePolicy,
  TCePamSession,
  useCePamResources,
  useCreateCePamAccessRequest,
  useCreateCePamAccount,
  useCreateCePamDiscoverySource,
  useCreateCePamFolder,
  useCreateCePamPosturePolicy,
  useCreateCePamResource,
  useDeleteCePamPosturePolicy,
  useDeleteCePamResource,
  useExecuteCePamSql,
  useHeartbeatCePamResource,
  useImportCePamDiscoveredAsset,
  useIssueCePamSessionTicket,
  useReviewCePamAccessRequest,
  useRotateCePamAccount,
  useSaveCePamRecording,
  useScanCePamDiscoverySource,
  useTerminateCePamSession
} from "@app/hooks/api/pamCe";
import type {
  TPamAccessRequest,
  TPamAccount,
  useCreatePamAccount,
  useCreatePamFolder,
  useDeletePamAccount,
  useDeletePamFolder,
  useGrantPamFolderAdminAccess,
  usePamAccountActions,
  usePamFolderActions,
  useUpdatePamAccount,
  useUpdatePamFolder,
  TPamAccountListItem,
  TPamAccountTypeMetadata,
  TPamFolderWithCount,
  TPamIdentityMember,
  useAddPamProductGroupMember,
  useAddPamProductIdentityMember,
  useAddPamProductUserMember,
  useGetPamAccessCapabilities,
  useListPamAccounts,
  useListPamFolders,
  useRemovePamProductGroupMember,
  useRemovePamProductIdentityMember,
  useRemovePamProductUserMember,
  useReviewPamAccessRequest,
  useRevokePamAccessRequest,
  useUpdatePamProductGroupMember,
  useUpdatePamProductIdentityMember,
  useUpdatePamProductUserMember
} from "@app/hooks/api/pam";

import type { MutationOf } from "../access/contract";
import type { V4QueryResult } from "../contract";
import type { PamOperationsAdapter } from "./operations/contract";
import type { PamWebAccessAdapter } from "./web-access/contract";

export type TPamFoldersParams = NonNullable<Parameters<typeof useListPamFolders>[0]>;
export type TPamAccountsParams = NonNullable<Parameters<typeof useListPamAccounts>[0]>;
export type TPamAccessCapabilities = NonNullable<
  ReturnType<typeof useGetPamAccessCapabilities>["data"]
>;

type PamSubdomainAdapters = PamOperationsAdapter & PamWebAccessAdapter;

export type PamAdapter = PamSubdomainAdapters & {
  useAccessCapabilities: () => V4QueryResult<TPamAccessCapabilities>;
  useFolders: (
    params?: TPamFoldersParams,
    options?: { enabled?: boolean }
  ) => V4QueryResult<TPamFolderWithCount[]>;
  useAccounts: (
    params?: TPamAccountsParams,
    options?: { enabled?: boolean }
  ) => V4QueryResult<TPamAccountListItem[]>;
  useAccountTypes: () => V4QueryResult<TPamAccountTypeMetadata[]>;
  useAccount: (accountId?: string) => V4QueryResult<TPamAccount>;
  useFolderActions: (folderId: string, enabled?: boolean) => ReturnType<typeof usePamFolderActions>;
  useAccountActions: (
    accountId: string,
    enabled?: boolean
  ) => ReturnType<typeof usePamAccountActions>;
  useCreateFolder: MutationOf<typeof useCreatePamFolder>;
  useUpdateFolder: MutationOf<typeof useUpdatePamFolder>;
  useDeleteFolder: MutationOf<typeof useDeletePamFolder>;
  useGrantFolderAdminAccess: MutationOf<typeof useGrantPamFolderAdminAccess>;
  useCreateAccount: MutationOf<typeof useCreatePamAccount>;
  useUpdateAccount: MutationOf<typeof useUpdatePamAccount>;
  useDeleteAccount: MutationOf<typeof useDeletePamAccount>;
  useProductIdentities: () => V4QueryResult<TPamIdentityMember[]>;
  useAddProductUserMember: MutationOf<typeof useAddPamProductUserMember>;
  useUpdateProductUserMember: MutationOf<typeof useUpdatePamProductUserMember>;
  useRemoveProductUserMember: MutationOf<typeof useRemovePamProductUserMember>;
  useAddProductGroupMember: MutationOf<typeof useAddPamProductGroupMember>;
  useUpdateProductGroupMember: MutationOf<typeof useUpdatePamProductGroupMember>;
  useRemoveProductGroupMember: MutationOf<typeof useRemovePamProductGroupMember>;
  useAddProductIdentityMember: MutationOf<typeof useAddPamProductIdentityMember>;
  useUpdateProductIdentityMember: MutationOf<typeof useUpdatePamProductIdentityMember>;
  useRemoveProductIdentityMember: MutationOf<typeof useRemovePamProductIdentityMember>;
  usePendingMyApproval: () => V4QueryResult<TPamAccessRequest[]>;
  useReviewAccessRequest: MutationOf<typeof useReviewPamAccessRequest>;
  useRevokeAccessRequest: MutationOf<typeof useRevokePamAccessRequest>;
  useCeFolders: () => V4QueryResult<TCePamFolder[]>;
  useCreateCeFolder: MutationOf<typeof useCreateCePamFolder>;
  useCeResources: () => ReturnType<typeof useCePamResources>;
  useCreateCeResource: MutationOf<typeof useCreateCePamResource>;
  useDeleteCeResource: MutationOf<typeof useDeleteCePamResource>;
  useHeartbeatCeResource: MutationOf<typeof useHeartbeatCePamResource>;
  useCeAccounts: () => V4QueryResult<TCePamAccount[]>;
  useCreateCeAccount: MutationOf<typeof useCreateCePamAccount>;
  useRotateCeAccount: MutationOf<typeof useRotateCePamAccount>;
  useCeAccessRequests: () => V4QueryResult<TCePamAccessRequest[]>;
  useCreateCeAccessRequest: MutationOf<typeof useCreateCePamAccessRequest>;
  useReviewCeAccessRequest: MutationOf<typeof useReviewCePamAccessRequest>;
  useCeSessions: () => V4QueryResult<TCePamSession[]>;
  useIssueCeSessionTicket: MutationOf<typeof useIssueCePamSessionTicket>;
  useTerminateCeSession: MutationOf<typeof useTerminateCePamSession>;
  useExecuteCeSql: MutationOf<typeof useExecuteCePamSql>;
  useSaveCeRecording: MutationOf<typeof useSaveCePamRecording>;
  useCeDiscovery: () => V4QueryResult<{
    sources: TCePamDiscoverySource[];
    assets: TCePamDiscoveredAsset[];
  }>;
  useCreateCeDiscoverySource: MutationOf<typeof useCreateCePamDiscoverySource>;
  useScanCeDiscoverySource: MutationOf<typeof useScanCePamDiscoverySource>;
  useImportCeDiscoveredAsset: MutationOf<typeof useImportCePamDiscoveredAsset>;
  useCePosturePolicies: () => V4QueryResult<TCePamPosturePolicy[]>;
  useCreateCePosturePolicy: MutationOf<typeof useCreateCePamPosturePolicy>;
  useDeleteCePosturePolicy: MutationOf<typeof useDeleteCePamPosturePolicy>;
};
