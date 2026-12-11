import { EventResultStatus, TEvent } from "@app/domains/platform/events/ce/module";

import { ScimUserDeactivatedEventV1 } from "./scim-ce-events";
import {
  SCIM_CE_USER_DEACTIVATED_CONSUMER,
  scimCeUserDeactivatedConsumerFactory
} from "./scim-ce-user-deactivated-consumer";

vi.mock("@app/lib/logger", () => ({
  logger: { info: () => {}, warn: () => {}, error: () => {}, debug: () => {} },
  initLogger: () => {}
}));

const ORG_ID = "00000000-0000-4000-8000-000000000001";
const USER_ID = "00000000-0000-4000-8000-000000000002";
const EVENT_ID = "00000000-0000-4000-8000-000000009000";

const makeEvent = (data: Record<string, unknown>, type = ScimUserDeactivatedEventV1.type): TEvent => ({
  specversion: "1.0",
  id: EVENT_ID,
  source: "urn:infisical:scim",
  type,
  time: new Date().toISOString(),
  data,
  isFinalAttempt: false
});

const build = (revoke: () => Promise<unknown> = async () => 1) => {
  const tokenService = { revokeAllMySessions: vi.fn(revoke) };
  return { consumer: scimCeUserDeactivatedConsumerFactory({ tokenService }), tokenService };
};

describe("scimCeUserDeactivatedConsumer", () => {
  it("uses the frozen consumer name and subscribes only to the deactivation event", () => {
    const { consumer } = build();
    expect(consumer.name).toBe("ce-scim-user-deactivated");
    expect(SCIM_CE_USER_DEACTIVATED_CONSUMER).toBe("ce-scim-user-deactivated");
    expect(consumer.subscribesTo(ScimUserDeactivatedEventV1.type)).toBe(true);
    expect(consumer.subscribesTo("com.infisical.scim.user.other.v1")).toBe(false);
  });

  it("revokes every session of the deactivated user and reports delivered", async () => {
    const { consumer, tokenService } = build();
    const [result] = await consumer.handle([makeEvent({ organizationId: ORG_ID, userId: USER_ID })]);
    expect(tokenService.revokeAllMySessions).toHaveBeenCalledWith(USER_ID);
    expect(result).toEqual({ id: EVENT_ID, status: EventResultStatus.Delivered });
  });

  it("asks for a retry when revoking fails", async () => {
    const { consumer } = build(async () => {
      throw new Error("db down");
    });
    const [result] = await consumer.handle([makeEvent({ organizationId: ORG_ID, userId: USER_ID })]);
    expect(result).toMatchObject({ id: EVENT_ID, status: EventResultStatus.Retry });
  });

  it("fails an unreadable payload without touching sessions", async () => {
    const { consumer, tokenService } = build();
    const [result] = await consumer.handle([makeEvent({ organizationId: "x" })]);
    expect(result).toMatchObject({ id: EVENT_ID, status: EventResultStatus.Failed });
    expect(tokenService.revokeAllMySessions).not.toHaveBeenCalled();
  });
});
