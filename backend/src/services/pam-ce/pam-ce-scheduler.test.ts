import { describe, expect, it, vi } from "vitest";

import { createPamCeScheduler } from "./pam-ce-scheduler";

describe("pam-ce-scheduler", () => {
  it("rotates due accounts and records failures without aborting remaining accounts", async () => {
    const rotateDueAccount = vi
      .fn()
      .mockRejectedValueOnce(new Error("remote unreachable"))
      .mockResolvedValueOnce(undefined);

    const scheduler = createPamCeScheduler({
      pamCeDAL: {
        listDueRotationAccounts: vi.fn().mockResolvedValue([
          { id: "acc-1", orgId: "org-1" },
          { id: "acc-2", orgId: "org-1" }
        ]),
        listAllResourcesForSweep: vi.fn().mockResolvedValue([]),
        listAllDiscoverySourcesForSweep: vi.fn().mockResolvedValue([])
      } as never,
      rotateDueAccount
    });

    const summary = await scheduler.runRotationSweep();
    expect(summary).toEqual({ rotated: 1, failed: 1 });
    expect(rotateDueAccount).toHaveBeenCalledTimes(2);
  });
  it("reports each scheduled discovery scan as a success", async () => {
    const onDiscoveryScanned = vi.fn().mockResolvedValue(undefined);
    const scheduler = createPamCeScheduler({
      pamCeDAL: {
        listAllDiscoverySourcesForSweep: vi
          .fn()
          .mockResolvedValue([{ id: "s1", orgId: "org-1", provider: "ldap", config: {} }]),
        upsertDiscoveredAsset: vi.fn(),
        updateDiscoverySourceScanned: vi.fn().mockResolvedValue(undefined)
      } as never,
      rotateDueAccount: vi.fn(),
      onDiscoveryScanned
    });

    await scheduler.runDiscoverySweep();

    expect(onDiscoveryScanned).toHaveBeenCalledWith({
      orgId: "org-1",
      sourceId: "s1",
      discoveryType: "ldap",
      status: "success",
      discoveredCount: 0
    });
  });

  it("reports a failed scheduled scan with its error", async () => {
    const onDiscoveryScanned = vi.fn().mockResolvedValue(undefined);
    const scheduler = createPamCeScheduler({
      pamCeDAL: {
        listAllDiscoverySourcesForSweep: vi
          .fn()
          .mockResolvedValue([{ id: "s1", orgId: "org-1", provider: "ldap", config: {} }]),
        upsertDiscoveredAsset: vi.fn(),
        updateDiscoverySourceScanned: vi.fn().mockRejectedValue(new Error("db down"))
      } as never,
      rotateDueAccount: vi.fn(),
      onDiscoveryScanned
    });

    await scheduler.runDiscoverySweep();

    expect(onDiscoveryScanned).toHaveBeenCalledWith(
      expect.objectContaining({ sourceId: "s1", status: "failed", errorMessage: "db down" })
    );
  });
});
