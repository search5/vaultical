import { describe, expect, it, vi } from "vitest";

import { notifyAfterCommit } from "./secret-change-ce-notify-fns";

vi.mock("@app/lib/logger", () => ({ logger: { warn: vi.fn() } }));

describe("notifyAfterCommit", () => {
  it("notifies after the transaction commits", async () => {
    const notify = vi.fn(async () => {});
    const commits: (() => void)[] = [];
    const tx = {
      executionPromise: new Promise<void>((resolve) => {
        commits.push(resolve);
      })
    } as never;

    await notifyAfterCommit(tx, notify);
    expect(notify).not.toHaveBeenCalled();
    commits[0]();
    await Promise.resolve();
    await Promise.resolve();
    expect(notify).toHaveBeenCalledTimes(1);
  });

  it("never notifies when the transaction rolls back", async () => {
    const notify = vi.fn(async () => {});
    const tx = { executionPromise: Promise.reject(new Error("rolled back")) } as never;

    await notifyAfterCommit(tx, notify);
    await new Promise<void>((resolve) => {
      setTimeout(resolve, 0);
    });
    expect(notify).not.toHaveBeenCalled();
  });

  it("notifies right away outside a transaction", async () => {
    const notify = vi.fn(async () => {});
    await notifyAfterCommit({} as never, notify);
    expect(notify).toHaveBeenCalledTimes(1);
  });
});
