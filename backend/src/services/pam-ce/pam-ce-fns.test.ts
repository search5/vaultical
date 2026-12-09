import { describe, expect, it } from "vitest";

import {
  buildAsciicastV2,
  classifySqlStatement,
  evaluateDevicePosture,
  formatSessionsCsv,
  generateStrongPassword,
  isSqlStatementBlocked,
  parseAsciicastV2,
  validateResourceHostAndPort
} from "./pam-ce-fns";
import { TPamDevicePosturePolicyRow, TPamSessionRow } from "./pam-ce-types";

describe("pam-ce-fns", () => {
  it("validates resource host and port bounds", () => {
    expect(validateResourceHostAndPort("db.internal", 5432)).toEqual({
      host: "db.internal",
      port: 5432
    });
    expect(() => validateResourceHostAndPort("", 5432)).toThrow();
    expect(() => validateResourceHostAndPort("db.internal", 70000)).toThrow();
  });

  it("generates high-entropy passwords of requested length", () => {
    const pw = generateStrongPassword(32);
    expect(pw.length).toBe(32);
    expect(generateStrongPassword(8).length).toBe(16);
  });

  it("classifies SQL statements and blocks DROP DATABASE or custom patterns", () => {
    expect(classifySqlStatement("/* comment */ SELECT 1")).toBe("SELECT");
    expect(isSqlStatementBlocked("SELECT * FROM users", {})).toEqual({ blocked: false });
    expect(isSqlStatementBlocked("DROP DATABASE prod;", {}).blocked).toBe(true);
    expect(
      isSqlStatementBlocked("TRUNCATE TABLE audit_logs;", {
        blockedSqlPatterns: ["\\bTRUNCATE\\b"]
      }).blocked
    ).toBe(true);
  });

  it("evaluates device posture policies accurately", () => {
    const now = new Date();
    const policies: TPamDevicePosturePolicyRow[] = [
      {
        id: "pol-1",
        orgId: "org-1",
        name: "Corp Endpoint Baseline",
        isActive: true,
        rules: {
          allowedOs: ["macOS", "Linux"],
          minOsVersion: "14.2.0",
          requireDiskEncryption: true,
          requireFirewall: true,
          requireMtlsCert: true
        },
        createdAt: now,
        updatedAt: now
      }
    ];

    expect(
      evaluateDevicePosture(
        {
          os: "macOS",
          osVersion: "15.1.0",
          diskEncrypted: true,
          firewallEnabled: true,
          mtlsCertValid: true
        },
        policies
      )
    ).toEqual({ compliant: true, violations: [] });

    const nonCompliant = evaluateDevicePosture(
      {
        os: "Windows",
        osVersion: "11.0.0",
        diskEncrypted: false,
        firewallEnabled: true,
        mtlsCertValid: false
      },
      policies
    );
    expect(nonCompliant.compliant).toBe(false);
    expect(nonCompliant.violations.length).toBe(4);
  });

  it("builds and parses asciicast v2 recordings and formats CSV session reports", () => {
    const raw = buildAsciicastV2(
      [
        { timeSec: 0.1, stream: "o", data: "$ whoami\r\n" },
        { timeSec: 0.25, stream: "o", data: "postgres\r\n" }
      ],
      100,
      30,
      1700000000
    );
    const parsed = parseAsciicastV2(raw);
    expect(parsed.header).toEqual({ version: 2, width: 100, height: 30, timestamp: 1700000000 });
    expect(parsed.events).toHaveLength(2);
    expect(parsed.events[1].data).toBe("postgres\r\n");

    const now = new Date("2026-12-09T00:00:00.000Z");
    const sessions: TPamSessionRow[] = [
      {
        id: "s-1",
        orgId: "org-1",
        accountId: "acc-1",
        userId: "u-1",
        accessRequestId: null,
        protocol: "postgres",
        status: "ended",
        clientIp: "127.0.0.1",
        startedAt: now,
        endedAt: now,
        expiresAt: now,
        terminatedByUserId: null
      }
    ];
    const csv = formatSessionsCsv(sessions);
    expect(csv).toContain("id,orgId,accountId,userId,protocol,status");
    expect(csv).toContain("s-1,org-1,acc-1,u-1,postgres,ended,127.0.0.1");
  });
});
