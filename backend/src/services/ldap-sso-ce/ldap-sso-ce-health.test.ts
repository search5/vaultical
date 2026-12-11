import { describe, expect, it, vi } from "vitest";

import { ldapHealthMonitorFactory } from "./ldap-sso-ce-health";

vi.mock("@app/lib/logger", () => ({
  logger: { info: vi.fn(), warn: vi.fn(), error: vi.fn() }
}));

const NOW = new Date("2026-12-11T00:00:00Z");
const ORG = "00000000-0000-4000-8000-00000000000a";
const CFG = "00000000-0000-4000-8000-00000000000c";

const build = (previous: "healthy" | "failed" | null, probe: { ok: true } | { ok: false; error: string }) => {
  const recordHealth = vi.fn().mockResolvedValue(undefined);
  const emit = vi.fn().mockResolvedValue(undefined);
  const monitor = ldapHealthMonitorFactory({
    ldapSsoCeDAL: {
      listActiveHealthTargets: vi.fn().mockResolvedValue([{ orgId: ORG, configId: CFG, healthStatus: previous }]),
      recordHealth
    },
    ldapSsoCeService: { probeConnection: vi.fn().mockResolvedValue(probe) },
    eventEmitter: { emit }
  });
  return { monitor, recordHealth, emit };
};

describe("ldap health monitor", () => {
  it("alerts on the healthy to failed transition and stores the status", async () => {
    const { monitor, recordHealth, emit } = build("healthy", { ok: false, error: "invalid credentials" });
    await monitor.runAll(NOW);
    expect(recordHealth).toHaveBeenCalledWith(ORG, {
      status: "failed",
      checkedAt: NOW,
      error: "invalid credentials"
    });
    const [events] = emit.mock.calls[0] as [{ type: string; data: Record<string, unknown> }[]];
    expect(events[0].type).toBe("ldap.connection.health-failed");
    expect(events[0].data).toMatchObject({
      orgId: ORG,
      resourceType: "ldap.connection",
      targetIds: [CFG],
      error: "invalid credentials"
    });
  });

  it("alerts when the first ever check fails", async () => {
    const { monitor, emit } = build(null, { ok: false, error: "timeout" });
    await monitor.runAll(NOW);
    expect(emit).toHaveBeenCalledTimes(1);
  });

  it("does not alert again while it stays failed", async () => {
    const { monitor, emit, recordHealth } = build("failed", { ok: false, error: "still down" });
    await monitor.runAll(NOW);
    expect(emit).not.toHaveBeenCalled();
    expect(recordHealth).toHaveBeenCalled();
  });

  it("records recovery without alerting", async () => {
    const { monitor, emit, recordHealth } = build("failed", { ok: true });
    await monitor.runAll(NOW);
    expect(emit).not.toHaveBeenCalled();
    expect(recordHealth).toHaveBeenCalledWith(ORG, { status: "healthy", checkedAt: NOW, error: null });
  });

  it("keeps checking the other organizations when one probe throws", async () => {
    const recordHealth = vi.fn().mockResolvedValue(undefined);
    const probeConnection = vi.fn().mockRejectedValueOnce(new Error("boom")).mockResolvedValueOnce({ ok: true });
    const monitor = ldapHealthMonitorFactory({
      ldapSsoCeDAL: {
        listActiveHealthTargets: vi.fn().mockResolvedValue([
          { orgId: "o1", configId: "c1", healthStatus: "healthy" },
          { orgId: "o2", configId: "c2", healthStatus: "healthy" }
        ]),
        recordHealth
      },
      ldapSsoCeService: { probeConnection },
      eventEmitter: { emit: vi.fn() }
    });
    await monitor.runAll(NOW);
    expect(recordHealth).toHaveBeenCalledWith("o2", expect.objectContaining({ status: "healthy" }));
  });
});
