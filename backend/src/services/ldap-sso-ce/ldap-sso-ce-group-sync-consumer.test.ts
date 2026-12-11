import { describe, expect, it, vi } from "vitest";

import { EventResultStatus, TEvent } from "@app/domains/platform/events/ce/module";

import { LdapGroupSyncRequestedEventV1 } from "./ldap-sso-ce-events";
import { ldapGroupSyncConsumerFactory, ldapGroupSyncSchedulerFactory } from "./ldap-sso-ce-group-sync";

vi.mock("@app/lib/logger", () => ({
  logger: { info: () => {}, warn: () => {}, error: () => {}, debug: () => {} },
  initLogger: () => {}
}));

const ORG_A = "00000000-0000-4000-8000-00000000000a";
const ORG_B = "00000000-0000-4000-8000-00000000000b";

const event = (organizationId: string, id: string): TEvent => ({
  specversion: "1.0",
  id,
  source: "urn:infisical:ldap",
  type: LdapGroupSyncRequestedEventV1.type,
  time: new Date().toISOString(),
  data: { organizationId },
  isFinalAttempt: false
});

describe("ldap group sync consumer", () => {
  it("syncs the organization and records one run summary", async () => {
    const syncGroups = vi
      .fn()
      .mockResolvedValue({ skipped: false, checked: 3, added: 2, removed: 1, missingFromDirectory: 1 });
    const recordSummary = vi.fn().mockResolvedValue(undefined);
    const consumer = ldapGroupSyncConsumerFactory({ ldapSsoCeService: { syncGroups }, recordSummary });

    const results = await consumer.handle([event(ORG_A, "e1")]);

    expect(results).toEqual([expect.objectContaining({ id: "e1", status: EventResultStatus.Delivered })]);
    expect(syncGroups).toHaveBeenCalledWith({ orgId: ORG_A });
    expect(recordSummary).toHaveBeenCalledWith(ORG_A, { checked: 3, added: 2, removed: 1, missingFromDirectory: 1 });
  });

  it("does not record a summary for a skipped run", async () => {
    const recordSummary = vi.fn();
    const consumer = ldapGroupSyncConsumerFactory({
      ldapSsoCeService: {
        syncGroups: vi
          .fn()
          .mockResolvedValue({ skipped: true, checked: 0, added: 0, removed: 0, missingFromDirectory: 0 })
      },
      recordSummary
    });
    const [result] = await consumer.handle([event(ORG_A, "e1")]);
    expect(result.status).toBe(EventResultStatus.Delivered);
    expect(recordSummary).not.toHaveBeenCalled();
  });

  it("retries only the organization whose directory failed", async () => {
    const syncGroups = vi.fn(async ({ orgId }: { orgId: string }) => {
      if (orgId === ORG_A) throw new Error("directory down");
      return { skipped: false, checked: 1, added: 0, removed: 0, missingFromDirectory: 0 };
    });
    const consumer = ldapGroupSyncConsumerFactory({ ldapSsoCeService: { syncGroups }, recordSummary: vi.fn() });
    const results = await consumer.handle([event(ORG_A, "e1"), event(ORG_B, "e2")]);
    expect(results.find((r) => r.id === "e1")?.status).toBe(EventResultStatus.Retry);
    expect(results.find((r) => r.id === "e2")?.status).toBe(EventResultStatus.Delivered);
  });

  it("subscribes only to the sync request event", () => {
    const consumer = ldapGroupSyncConsumerFactory({
      ldapSsoCeService: { syncGroups: vi.fn() },
      recordSummary: vi.fn()
    });
    expect(consumer.name).toBe("ce-ldap-group-sync");
    expect(consumer.subscribesTo(LdapGroupSyncRequestedEventV1.type)).toBe(true);
    expect(consumer.subscribesTo("com.infisical.other.thing.done.v1")).toBe(false);
  });
});

describe("ldap group sync scheduler", () => {
  const now = new Date("2026-12-11T12:00:00Z");

  it("emits one event per organization whose interval has elapsed", async () => {
    const emit = vi.fn().mockResolvedValue(undefined);
    const scheduler = ldapGroupSyncSchedulerFactory({
      ldapSsoCeDAL: {
        listPeriodicSyncCandidates: vi.fn().mockResolvedValue([
          { orgId: ORG_A, syncIntervalMinutes: 60, lastGroupSyncAt: new Date("2026-12-11T10:00:00Z") },
          { orgId: ORG_B, syncIntervalMinutes: 60, lastGroupSyncAt: new Date("2026-12-11T11:45:00Z") }
        ])
      },
      eventEmitter: { emit }
    });

    const count = await scheduler.requestDueSyncs(now);

    expect(count).toBe(1);
    expect(emit).toHaveBeenCalledTimes(1);
    const [events] = emit.mock.calls[0] as [{ data: { organizationId: string } }[]];
    expect(events.map((e) => e.data.organizationId)).toEqual([ORG_A]);
  });

  it("emits nothing when no organization is due", async () => {
    const emit = vi.fn();
    const scheduler = ldapGroupSyncSchedulerFactory({
      ldapSsoCeDAL: { listPeriodicSyncCandidates: vi.fn().mockResolvedValue([]) },
      eventEmitter: { emit }
    });
    expect(await scheduler.requestDueSyncs(now)).toBe(0);
    expect(emit).not.toHaveBeenCalled();
  });

  it("requests a sync for one organization on demand", async () => {
    const emit = vi.fn().mockResolvedValue(undefined);
    const scheduler = ldapGroupSyncSchedulerFactory({
      ldapSsoCeDAL: { listPeriodicSyncCandidates: vi.fn() },
      eventEmitter: { emit }
    });
    await scheduler.requestSync(ORG_A);
    const [events] = emit.mock.calls[0] as [{ type: string; data: { organizationId: string } }[]];
    expect(events[0].type).toBe(LdapGroupSyncRequestedEventV1.type);
    expect(events[0].data.organizationId).toBe(ORG_A);
  });
});
