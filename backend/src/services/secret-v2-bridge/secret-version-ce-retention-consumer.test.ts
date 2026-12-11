import { describe, expect, it, vi } from "vitest";

import { EventResultStatus } from "@app/domains/platform/events/ce/module";

import { SecretVersionRetentionPolicyChangedEventV1 } from "./secret-version-ce-events";
import { secretVersionRetentionConsumerFactory } from "./secret-version-ce-retention-consumer";

vi.mock("@app/lib/logger", () => ({ logger: { warn: vi.fn(), error: vi.fn(), info: vi.fn() } }));

const event = (id: string, projectId: string) => ({
  ...SecretVersionRetentionPolicyChangedEventV1.build({ projectId }),
  id
});

describe("secretVersionRetentionConsumerFactory", () => {
  it("is named with the ce- prefix and subscribes to the policy-changed event only", () => {
    const consumer = secretVersionRetentionConsumerFactory({ pruneProjectVersions: vi.fn() });
    expect(consumer.name).toBe("ce-secret-version-retention-policy");
    expect(consumer.subscribesTo(SecretVersionRetentionPolicyChangedEventV1.type)).toBe(true);
    expect(consumer.subscribesTo("ldap.group-sync.requested.v1")).toBe(false);
  });

  it("prunes each project of the batch and reports every event as delivered", async () => {
    const pruneProjectVersions = vi.fn().mockResolvedValue({ prunedCount: 2 });
    const consumer = secretVersionRetentionConsumerFactory({ pruneProjectVersions });

    const results = await consumer.handle([event("e1", "p1"), event("e2", "p2"), event("e3", "p1")] as never);

    expect(results.map((r) => r.status)).toEqual([
      EventResultStatus.Delivered,
      EventResultStatus.Delivered,
      EventResultStatus.Delivered
    ]);
    expect(
      (pruneProjectVersions.mock.calls as Array<[{ projectId: string }]>).map(([arg]) => arg.projectId).sort()
    ).toEqual(["p1", "p1", "p2"]);
  });

  it("retries only the event whose project failed", async () => {
    const pruneProjectVersions = vi.fn().mockImplementation(async ({ projectId }: { projectId: string }) => {
      if (projectId === "bad") throw new Error("db down");
      return { prunedCount: 0 };
    });
    const consumer = secretVersionRetentionConsumerFactory({ pruneProjectVersions });

    const results = await consumer.handle([event("e1", "ok"), event("e2", "bad")] as never);

    expect(results.find((r) => r.id === "e1")?.status).toBe(EventResultStatus.Delivered);
    expect(results.find((r) => r.id === "e2")).toMatchObject({ status: EventResultStatus.Retry, error: "db down" });
  });

  it("marks a payload it cannot parse as failed instead of retrying forever", async () => {
    const consumer = secretVersionRetentionConsumerFactory({ pruneProjectVersions: vi.fn() });
    const results = await consumer.handle([
      { id: "e1", type: SecretVersionRetentionPolicyChangedEventV1.type, data: { nope: true } }
    ] as never);
    expect(results[0].status).toBe(EventResultStatus.Failed);
  });
});
