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
});
