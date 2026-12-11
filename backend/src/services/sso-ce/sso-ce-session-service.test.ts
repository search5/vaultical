import { describe, expect, it, vi } from "vitest";

import { TDbClient } from "@app/db";
import { AuthMethod } from "@app/lib/auth/actor-types";
import { BadRequestError, ForbiddenRequestError } from "@app/lib/errors";

import { splitFullName, ssoCeSessionServiceFactory } from "./sso-ce-session-service";

const unusedIdentityDeps = {
  userDAL: {} as never,
  userAliasDAL: {} as never,
  orgDAL: {} as never,
  emailDomainDAL: {} as never,
  auditLogService: {} as never
};

describe("ssoCeSessionService", () => {
  it("splits full names cleanly", () => {
    expect(splitFullName("Jane Doe")).toEqual({ firstName: "Jane", lastName: "Doe" });
    expect(splitFullName("Madonna")).toEqual({ firstName: "Madonna", lastName: "" });
    expect(splitFullName("  Ada   Lovelace Byron  ")).toEqual({
      firstName: "Ada",
      lastName: "Lovelace Byron"
    });
    expect(splitFullName(null)).toEqual({ firstName: "", lastName: "" });
  });

  it("rejects invalid email addresses before touching the database", async () => {
    const transaction = vi.fn();
    const db = { transaction } as unknown as TDbClient;
    const generateUserTokens = vi.fn();
    const service = ssoCeSessionServiceFactory({ db, generateUserTokens, ...unusedIdentityDeps });

    await expect(
      service.provisionAndIssueTokens({
        orgId: "org-1",
        email: "not-an-email",
        authMethod: AuthMethod.OIDC,
        ip: "127.0.0.1",
        userAgent: "test"
      })
    ).rejects.toThrow(BadRequestError);
    expect(transaction).not.toHaveBeenCalled();
  });

  it("provisions a new user, org membership, and issues session tokens", async () => {
    const insertedTables: string[] = [];
    const tx = vi.fn((table: string) => ({
      whereRaw: vi.fn().mockReturnValue({ first: vi.fn().mockResolvedValue(null) }),
      where: vi.fn().mockReturnValue({
        first: vi.fn().mockResolvedValue(null),
        select: vi.fn().mockResolvedValue([])
      }),
      insert: vi.fn().mockImplementation((payload: Record<string, unknown>) => {
        insertedTables.push(table);
        return {
          returning: vi.fn().mockResolvedValue([
            {
              id: table === "users" ? "user-new" : "mem-new",
              email: payload.email ?? "alice@example.com",
              firstName: payload.firstName ?? "Alice",
              lastName: payload.lastName ?? "Smith"
            }
          ])
        };
      })
    }));
    const db = {
      transaction: vi.fn(async (fn: (t: unknown) => Promise<unknown>) => fn(tx))
    } as unknown as TDbClient;
    const generateUserTokens = vi.fn().mockResolvedValue({ access: "jwt-acc", refresh: "jwt-ref" });

    const service = ssoCeSessionServiceFactory({ db, generateUserTokens, ...unusedIdentityDeps });
    const result = await service.provisionAndIssueTokens({
      orgId: "org-1",
      email: "Alice@Example.com",
      firstName: "Alice",
      lastName: "Smith",
      authMethod: AuthMethod.OIDC,
      ip: "127.0.0.1",
      userAgent: "Mozilla"
    });

    expect(result.user.email).toBe("alice@example.com");
    expect(result.tokens).toEqual({ access: "jwt-acc", refresh: "jwt-ref" });
    expect(insertedTables).toEqual(["users", "memberships", "membership_roles"]);
    expect(generateUserTokens).toHaveBeenCalledWith({
      userId: "user-new",
      ip: "127.0.0.1",
      userAgent: "Mozilla",
      organizationId: "org-1",
      authMethod: AuthMethod.OIDC,
      isMfaVerified: false
    });
  });

  it("rejects new users when autoProvisionUsers is false", async () => {
    const tx = vi.fn(() => ({
      whereRaw: vi.fn().mockReturnValue({ first: vi.fn().mockResolvedValue(null) }),
      where: vi.fn().mockReturnValue({ first: vi.fn().mockResolvedValue(null) }),
      insert: vi.fn()
    }));
    const db = {
      transaction: vi.fn(async (fn: (t: unknown) => Promise<unknown>) => fn(tx))
    } as unknown as TDbClient;
    const generateUserTokens = vi.fn();

    const service = ssoCeSessionServiceFactory({ db, generateUserTokens, ...unusedIdentityDeps });
    await expect(
      service.provisionAndIssueTokens({
        orgId: "org-1",
        email: "new-user@example.com",
        autoProvisionUsers: false,
        authMethod: AuthMethod.LDAP,
        ip: "127.0.0.1",
        userAgent: "vitest"
      })
    ).rejects.toThrow(ForbiddenRequestError);
    expect(generateUserTokens).not.toHaveBeenCalled();
  });
});
