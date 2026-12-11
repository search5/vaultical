import http from "node:http";
import { AddressInfo } from "node:net";

import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { guardedFetch } from "./agent-vault-ce-guarded-fetch";

let server: http.Server;
let port = 0;
const hits: string[] = [];

beforeAll(async () => {
  server = http.createServer((req, res) => {
    hits.push(`${req.method} ${req.url}`);
    if (req.url === "/redirect") {
      res.statusCode = 302;
      res.setHeader("Location", "/final");
      res.end();
      return;
    }
    if (req.url === "/slow") {
      setTimeout(() => res.end("late"), 2000);
      return;
    }
    if (req.url === "/big") {
      res.end("x".repeat(100_000));
      return;
    }
    res.end("ok");
  });
  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", resolve);
  });
  port = (server.address() as AddressInfo).port;
});

beforeEach(() => {
  hits.length = 0;
});

afterAll(() => {
  server.close();
});

describe("guardedFetch", () => {
  it("S2: refuses to connect to loopback unless allowPrivateNetwork", async () => {
    await expect(
      guardedFetch(`http://127.0.0.1:${port}/`, { allowPrivateNetwork: false, timeoutMs: 1000, maxResponseBytes: 1000 })
    ).rejects.toThrow(/blocked/i);
    expect(hits).toHaveLength(0);
  });

  it("S2: a hostname that resolves to a private IP at connect time is refused (rebinding)", async () => {
    await expect(
      guardedFetch(`http://rebind.test:${port}/`, {
        allowPrivateNetwork: false,
        timeoutMs: 1000,
        maxResponseBytes: 1000,
        lookup: (_host, _opts, cb) => cb(null, "127.0.0.1", 4)
      })
    ).rejects.toThrow(/blocked/i);
    expect(hits).toHaveLength(0);
  });

  it("S2: DNS failure is refused", async () => {
    await expect(
      guardedFetch(`http://nx.test:${port}/`, {
        allowPrivateNetwork: true,
        timeoutMs: 1000,
        maxResponseBytes: 1000,
        lookup: (_host, _opts, cb) => cb(Object.assign(new Error("ENOTFOUND"), { code: "ENOTFOUND" }), "", 4)
      })
    ).rejects.toThrow();
  });

  it("S1: does not follow redirects", async () => {
    const res = await guardedFetch(`http://127.0.0.1:${port}/redirect`, {
      allowPrivateNetwork: true,
      timeoutMs: 1000,
      maxResponseBytes: 1000
    });
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("/final");
    expect(hits).toEqual(["GET /redirect"]);
  });

  it("S6: times out a slow upstream", async () => {
    await expect(
      guardedFetch(`http://127.0.0.1:${port}/slow`, { allowPrivateNetwork: true, timeoutMs: 200, maxResponseBytes: 1000 })
    ).rejects.toThrow();
  });

  it("S6: rejects responses over the byte limit", async () => {
    await expect(
      guardedFetch(`http://127.0.0.1:${port}/big`, { allowPrivateNetwork: true, timeoutMs: 1000, maxResponseBytes: 1000 })
    ).rejects.toThrow(/exceeds/i);
  });

  it("returns the body under the limit", async () => {
    const res = await guardedFetch(`http://127.0.0.1:${port}/`, {
      allowPrivateNetwork: true,
      timeoutMs: 1000,
      maxResponseBytes: 1000
    });
    expect(res.status).toBe(200);
    expect(res.text).toBe("ok");
  });
});
