import { describe, expect, it } from "vitest";

import { evaluateMcpToolCalls, findBundleHostConflict, validateMcpCustomHeaders, validateMcpServerUrl } from "./agent-vault-ce-mcp-fns";

const call = (name: string, id = 1) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: {} } });

describe("evaluateMcpToolCalls", () => {
  it("allows every tool when no allow list is set", () => {
    expect(evaluateMcpToolCalls(JSON.stringify(call("anything")), null)).toEqual({
      allowed: true,
      calls: [{ tool: "anything" }]
    });
  });

  it("allows a tool on the list and rejects one outside it", () => {
    expect(evaluateMcpToolCalls(JSON.stringify(call("read")), ["read"]).allowed).toBe(true);
    expect(evaluateMcpToolCalls(JSON.stringify(call("write")), ["read"])).toEqual({
      allowed: false,
      reason: "MCP tool 'write' is not in the allowed tools of this service.",
      calls: [{ tool: "write" }]
    });
  });

  it("rejects the whole batch when one call is outside the list", () => {
    const batch = JSON.stringify([call("read", 1), call("write", 2), call("read", 3)]);
    const result = evaluateMcpToolCalls(batch, ["read"]);
    expect(result.allowed).toBe(false);
    expect(result.calls.map((c) => c.tool)).toEqual(["read", "write", "read"]);
  });

  it("ignores messages that are not tool calls", () => {
    const body = JSON.stringify([
      { jsonrpc: "2.0", id: 1, method: "tools/list" },
      { jsonrpc: "2.0", method: "notifications/initialized" }
    ]);
    expect(evaluateMcpToolCalls(body, ["read"])).toEqual({ allowed: true, calls: [] });
  });

  it("rejects a tools/call without a usable tool name when an allow list is set", () => {
    const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: {} });
    expect(evaluateMcpToolCalls(body, ["read"]).allowed).toBe(false);
  });

  it("rejects a body that is not JSON when an allow list is set, and passes it through otherwise", () => {
    expect(evaluateMcpToolCalls("not json", ["read"]).allowed).toBe(false);
    expect(evaluateMcpToolCalls("not json", null)).toEqual({ allowed: true, calls: [] });
  });

  it("matches tool names exactly", () => {
    expect(evaluateMcpToolCalls(JSON.stringify(call("Read")), ["read"]).allowed).toBe(false);
  });
});

describe("validateMcpServerUrl", () => {
  it("accepts an https url and reports its host and port", () => {
    expect(validateMcpServerUrl("https://mcp.example.com/v1/mcp")).toEqual({
      ok: true,
      host: "mcp.example.com",
      port: 443
    });
    expect(validateMcpServerUrl("https://mcp.example.com:8443/mcp")).toMatchObject({ ok: true, port: 8443 });
  });

  it.each([
    "http://mcp.example.com",
    "https://user:pw@mcp.example.com",
    "https://mcp.example.com/mcp?token=1",
    "https://mcp.example.com/mcp#frag",
    "not a url"
  ])("rejects %s", (url) => {
    expect(validateMcpServerUrl(url).ok).toBe(false);
  });
});

describe("validateMcpCustomHeaders", () => {
  it("accepts ordinary custom headers", () => {
    expect(validateMcpCustomHeaders({ "X-Org-Id": "42" }, "Authorization")).toEqual({ ok: true });
  });

  it("rejects the credential header and headers the proxy sets itself, case-insensitively", () => {
    expect(validateMcpCustomHeaders({ authorization: "x" }, "Authorization").ok).toBe(false);
    expect(validateMcpCustomHeaders({ "X-Key": "x" }, "x-key").ok).toBe(false);
    expect(validateMcpCustomHeaders({ Host: "x" }, "Authorization").ok).toBe(false);
    expect(validateMcpCustomHeaders({ "Content-Length": "1" }, "Authorization").ok).toBe(false);
  });

  it("rejects header names and values that are not valid", () => {
    expect(validateMcpCustomHeaders({ "Bad Name": "x" }, "Authorization").ok).toBe(false);
    expect(validateMcpCustomHeaders({ "X-A": "line\nbreak" }, "Authorization").ok).toBe(false);
  });
});

describe("findBundleHostConflict", () => {
  const svc = (id: string, serviceType: "http" | "mcp", allowedHosts: string[], name = id) => ({
    id,
    name,
    serviceType,
    allowedHosts
  });

  it("reports two services that cover the same host when one of them is an MCP service", () => {
    expect(
      findBundleHostConflict([svc("a", "mcp", ["mcp.example.com"], "Docs"), svc("b", "http", ["MCP.example.com"], "API")])
    ).toEqual({ host: "mcp.example.com", names: ["Docs", "API"] });
  });

  it("allows different hosts, and two plain HTTP services on one host as before", () => {
    expect(findBundleHostConflict([svc("a", "mcp", ["a.example.com"]), svc("b", "mcp", ["b.example.com"])])).toBeNull();
    expect(findBundleHostConflict([svc("a", "http", ["x.example.com"]), svc("b", "http", ["x.example.com"])])).toBeNull();
  });
});
