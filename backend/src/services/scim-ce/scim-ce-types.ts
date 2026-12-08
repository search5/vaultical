export const SCIM_SCHEMAS = {
  USER: "urn:ietf:params:scim:schemas:core:2.0:User",
  GROUP: "urn:ietf:params:scim:schemas:core:2.0:Group",
  LIST_RESPONSE: "urn:ietf:params:scim:api:messages:2.0:ListResponse",
  PATCH_OP: "urn:ietf:params:scim:api:messages:2.0:PatchOp",
  ERROR: "urn:ietf:params:scim:api:messages:2.0:Error",
  SERVICE_PROVIDER_CONFIG: "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig",
  RESOURCE_TYPE: "urn:ietf:params:scim:schemas:core:2.0:ResourceType",
  SCHEMA: "urn:ietf:params:scim:schemas:core:2.0:Schema"
} as const;

export type TCeScimTokenRow = {
  id: string;
  orgId: string;
  description: string;
  tokenPrefix: string;
  tokenHash: string;
  ttlDays: number | null;
  expiresAt: Date | null;
  lastUsedAt: Date | null;
  createdByUserId: string | null;
  createdAt: Date;
  updatedAt: Date;
};

export type TCeScimTokenPublic = Omit<TCeScimTokenRow, "tokenHash">;

export type TCeScimEventRow = {
  id: string;
  orgId: string;
  tokenId: string | null;
  method: string;
  path: string;
  resourceType: "User" | "Group";
  resourceId: string | null;
  statusCode: number;
  summary: string;
  createdAt: Date;
};

export type TScimUserRecord = {
  id: string;
  email: string;
  firstName: string;
  lastName: string;
  isActive: boolean;
  externalId: string | null;
  createdAt: Date;
  updatedAt: Date;
};

export type TScimGroupMemberRecord = {
  userId: string;
  email: string;
};

export type TScimGroupRecord = {
  id: string;
  name: string;
  slug: string;
  externalId: string | null;
  members: TScimGroupMemberRecord[];
  createdAt: Date;
  updatedAt: Date;
};

export type TScimPatchOperation = {
  op: string;
  path?: string;
  value?: unknown;
};

export type TScimUserPayload = {
  externalId?: string | null;
  userName?: string;
  name?: {
    givenName?: string | null;
    familyName?: string | null;
    formatted?: string | null;
  };
  displayName?: string | null;
  emails?: Array<{ value: string; type?: string; primary?: boolean }>;
  active?: boolean;
};

export type TScimGroupPayload = {
  externalId?: string | null;
  displayName: string;
  members?: Array<{ value: string; display?: string }>;
};

export class ScimHttpError extends Error {
  statusCode: number;

  scimType?: string;

  constructor(statusCode: number, detail: string, scimType?: string) {
    super(detail);
    this.name = "ScimHttpError";
    this.statusCode = statusCode;
    this.scimType = scimType;
  }
}
