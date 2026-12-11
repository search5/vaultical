import type { EventType } from "../event-type";

export type TCeSsoProtocol = "oidc" | "oauth2" | "saml" | "ldap";

export interface CeSsoConfigUpsertEvent {
  type: EventType.CE_SSO_CONFIG_UPSERT;
  metadata: {
    protocol: TCeSsoProtocol;
    isActive: boolean;
    enforceSso?: boolean;
  };
}

export interface CeSsoConfigDeleteEvent {
  type: EventType.CE_SSO_CONFIG_DELETE;
  metadata: {
    protocol: TCeSsoProtocol;
  };
}

export interface CeScimTokenCreateEvent {
  type: EventType.CE_SCIM_TOKEN_CREATE;
  metadata: {
    tokenId: string;
    tokenPrefix: string;
  };
}

export interface CeScimTokenDeleteEvent {
  type: EventType.CE_SCIM_TOKEN_DELETE;
  metadata: {
    tokenId: string;
  };
}

export interface CeRoleAssignEvent {
  type: EventType.CE_ROLE_ASSIGN;
  metadata: {
    scope: "project" | "org";
    roleId: string;
    roleSlug: string;
    actorType: string;
    actorId: string;
  };
}

export interface CeRoleUnassignEvent {
  type: EventType.CE_ROLE_UNASSIGN;
  metadata: {
    scope: "project" | "org";
    roleId: string;
    roleSlug: string;
    actorType: string;
    actorId: string;
  };
}

export interface CePrivilegeCreateEvent {
  type: EventType.CE_PRIVILEGE_CREATE;
  metadata: { privilegeId: string; name: string; actorType: string; actorId: string };
}

export interface CePrivilegeUpdateEvent {
  type: EventType.CE_PRIVILEGE_UPDATE;
  metadata: { privilegeId: string; name: string; actorType: string; actorId: string };
}

export interface CePrivilegeDeleteEvent {
  type: EventType.CE_PRIVILEGE_DELETE;
  metadata: { privilegeId: string; name: string; actorType: string; actorId: string };
}

export interface CeSecretVersionRetentionUpdateEvent {
  type: EventType.CE_SECRET_VERSION_RETENTION_UPDATE;
  metadata: { maxVersions: number | null; retentionDays: number | null };
}

export interface CePitrRollbackEvent {
  type: EventType.CE_PITR_ROLLBACK;
  metadata: {
    commitId: string;
    mode: string;
    scope: string;
    environment: string;
    secretPath: string;
    restoredCount: number;
  };
}

export interface CePamResourceCreateEvent {
  type: EventType.CE_PAM_RESOURCE_CREATE;
  metadata: {
    resourceId: string;
    resourceType: string;
    name: string;
  };
}

export interface CePamAccountCreateEvent {
  type: EventType.CE_PAM_ACCOUNT_CREATE;
  metadata: { accountId: string; resourceId: string; name: string; username: string };
}

export interface CePamAccountUpdateEvent {
  type: EventType.CE_PAM_ACCOUNT_UPDATE;
  metadata: { accountId: string; resourceId: string; name: string };
}

export interface CePamAccountDeleteEvent {
  type: EventType.CE_PAM_ACCOUNT_DELETE;
  metadata: { accountId: string; name: string };
}

export interface CeScimUserCreateEvent {
  type: EventType.CE_SCIM_USER_CREATE;
  metadata: { tokenId: string; resourceId: string | null; summary: string };
}

export interface CeScimUserUpdateEvent {
  type: EventType.CE_SCIM_USER_UPDATE;
  metadata: { tokenId: string; resourceId: string | null; summary: string };
}

export interface CeScimUserDeleteEvent {
  type: EventType.CE_SCIM_USER_DELETE;
  metadata: { tokenId: string; resourceId: string | null; summary: string };
}

export interface CeScimGroupCreateEvent {
  type: EventType.CE_SCIM_GROUP_CREATE;
  metadata: { tokenId: string; resourceId: string | null; summary: string };
}

export interface CeScimGroupUpdateEvent {
  type: EventType.CE_SCIM_GROUP_UPDATE;
  metadata: { tokenId: string; resourceId: string | null; summary: string };
}

export interface CeScimGroupDeleteEvent {
  type: EventType.CE_SCIM_GROUP_DELETE;
  metadata: { tokenId: string; resourceId: string | null; summary: string };
}

export interface CeLdapGroupSyncEvent {
  type: EventType.CE_LDAP_GROUP_SYNC;
  metadata: { checked: number; added: number; removed: number; missingFromDirectory: number };
}

export type TCeAuditLogEvent =
  | CeSsoConfigUpsertEvent
  | CeSsoConfigDeleteEvent
  | CeScimTokenCreateEvent
  | CeScimTokenDeleteEvent
  | CeRoleAssignEvent
  | CeRoleUnassignEvent
  | CePrivilegeCreateEvent
  | CePrivilegeUpdateEvent
  | CePrivilegeDeleteEvent
  | CePitrRollbackEvent
  | CeSecretVersionRetentionUpdateEvent
  | CePamResourceCreateEvent
  | CePamAccountCreateEvent
  | CePamAccountUpdateEvent
  | CePamAccountDeleteEvent
  | CeLdapGroupSyncEvent
  | CeScimUserCreateEvent
  | CeScimUserUpdateEvent
  | CeScimUserDeleteEvent
  | CeScimGroupCreateEvent
  | CeScimGroupUpdateEvent
  | CeScimGroupDeleteEvent;
