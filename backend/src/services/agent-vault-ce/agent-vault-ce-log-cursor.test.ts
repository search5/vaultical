import { describe, expect, it } from "vitest";

import { decodeLogCursor, encodeLogCursor, paginateLogRows, parseLogTarget } from "./agent-vault-ce-log-cursor";

const row = (id: string, iso: string) => ({ id, createdAt: new Date(iso) });

describe("log cursor", () => {
  it("round-trips a position", () => {
    const cursor = encodeLogCursor({ createdAt: new Date("2026-12-11T10:00:00.123Z"), id: "abc" });
    expect(decodeLogCursor(cursor)).toEqual({ createdAt: new Date("2026-12-11T10:00:00.123Z"), id: "abc" });
  });

  it.each([
    "",
    "not-base64!!",
    Buffer.from("{}").toString("base64url"),
    Buffer.from('{"t":"x","i":1}').toString("base64url")
  ])("rejects a malformed cursor %s", (value) => {
    expect(() => decodeLogCursor(value)).toThrow(/cursor/i);
  });
});

describe("paginateLogRows", () => {
  const rows = [row("3", "2026-12-11T10:03:00Z"), row("2", "2026-12-11T10:02:00Z"), row("1", "2026-12-11T10:01:00Z")];

  it("returns every row and no cursor when the page is not full", () => {
    expect(paginateLogRows(rows, 5)).toEqual({ items: rows, nextCursor: null });
  });

  it("trims the extra probe row and points the cursor at the last returned row", () => {
    const page = paginateLogRows(rows, 2);
    expect(page.items.map((r) => r.id)).toEqual(["3", "2"]);
    expect(decodeLogCursor(page.nextCursor as string)).toEqual({ createdAt: rows[1].createdAt, id: "2" });
  });

  it("returns no cursor when the page holds exactly the limit", () => {
    expect(paginateLogRows(rows, 3).nextCursor).toBeNull();
  });
});

describe("parseLogTarget", () => {
  it("splits a logged target into host, port and path without the query", () => {
    expect(parseLogTarget("https://api.example.com/v1/items?x=1")).toEqual({
      host: "api.example.com",
      port: 443,
      path: "/v1/items"
    });
    expect(parseLogTarget("http://127.0.0.1:8080/a")).toEqual({ host: "127.0.0.1", port: 8080, path: "/a" });
  });

  it("returns nulls for a target that is not a URL", () => {
    expect(parseLogTarget("not a url")).toEqual({ host: null, port: null, path: null });
  });
});
