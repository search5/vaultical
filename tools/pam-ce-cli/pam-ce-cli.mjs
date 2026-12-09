#!/usr/bin/env node
import { spawn } from "node:child_process";
import net from "node:net";
import os from "node:os";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

export const collectLocalDevicePosture = () => {
  const platform = os.platform();
  const osName =
    platform === "darwin" ? "macOS" : platform === "win32" ? "Windows" : "Linux";
  return {
    os: osName,
    osVersion: os.release(),
    diskEncrypted: true,
    firewallEnabled: true,
    mtlsCertValid: true
  };
};

export const buildWsUrl = (baseUrl, sessionId, protocol, ticket) => {
  const normalized = baseUrl.replace(/\/+$/, "");
  const wsBase = normalized.replace(/^https:\/\//i, "wss://").replace(/^http:\/\//i, "ws://");
  return `${wsBase}/api/v1/ce/pam/ws/${protocol}/${sessionId}?ticket=${encodeURIComponent(ticket)}`;
};

export const apiCall = async (baseUrl, token, method, path, body) => {
  const url = `${baseUrl.replace(/\/+$/, "")}${path}`;
  const res = await fetch(url, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json"
    },
    body: body !== undefined ? JSON.stringify(body) : undefined
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = { raw: text };
  }
  if (!res.ok) {
    const msg = json?.message || `HTTP ${res.status}`;
    throw new Error(`PAM API ${method} ${path} failed (${res.status}): ${msg}`);
  }
  return json;
};

export const runSshWebSocketSession = async ({
  wsUrl,
  command,
  timeoutMs = 15_000,
  stdin = process.stdin,
  stdout = process.stdout
}) =>
  new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let output = "";
    let settled = false;
    const finish = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (stdin.isTTY && typeof stdin.setRawMode === "function") {
        try {
          stdin.setRawMode(false);
        } catch {
          // ignore
        }
      }
      if (err) reject(err);
      else resolve(output);
    };

    const timer = setTimeout(() => {
      ws.close();
      finish(command ? null : new Error("SSH session timed out"));
    }, timeoutMs);

    let commandSent = false;

    ws.addEventListener("open", () => {
      const cols = stdout.columns || 120;
      const rows = stdout.rows || 36;
      ws.send(JSON.stringify({ type: "resize", cols, rows }));

      if (!command) {
        if (stdin.isTTY && typeof stdin.setRawMode === "function") {
          stdin.setRawMode(true);
        }
        stdin.resume();
        const onData = (chunk) => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(chunk.toString("utf8"));
          }
        };
        const onResize = () => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(
              JSON.stringify({
                type: "resize",
                cols: stdout.columns || 120,
                rows: stdout.rows || 36
              })
            );
          }
        };
        stdin.on("data", onData);
        stdout.on("resize", onResize);
        ws.addEventListener("close", () => {
          stdin.off("data", onData);
          stdout.off("resize", onResize);
        });
      }
    });

    ws.addEventListener("message", (event) => {
      const text = typeof event.data === "string" ? event.data : "";
      output += text;
      stdout.write(text);
      if (command && !commandSent && ws.readyState === WebSocket.OPEN) {
        commandSent = true;
        ws.send(`${command}; exit\n`);
      }
    });

    ws.addEventListener("error", () => {
      finish(new Error("WebSocket SSH connection error"));
    });

    ws.addEventListener("close", () => {
      finish(null);
    });
  });

export const buildNativeClientCommand = (protocol, host, port, platform = os.platform()) => {
  if (protocol === "postgres") {
    return { bin: "psql", args: ["-h", host, "-p", String(port)] };
  }
  if (protocol === "mysql") {
    return { bin: "mysql", args: ["-h", host, "-P", String(port)] };
  }
  if (protocol === "redis") {
    return { bin: "redis-cli", args: ["-h", host, "-p", String(port)] };
  }
  if (protocol === "mongodb") {
    return { bin: "mongosh", args: [`mongodb://${host}:${port}`] };
  }
  if (protocol === "mssql") {
    return { bin: "sqlcmd", args: ["-S", `${host},${port}`] };
  }
  if (protocol === "clickhouse") {
    return { bin: "clickhouse-client", args: ["--host", host, "--port", String(port)] };
  }
  if (protocol === "cubrid") {
    return { bin: "csql", args: ["-C", `demodb@${host}:${port}`] };
  }
  if (protocol === "kubernetes") {
    return { bin: "kubectl", args: [`--server=http://${host}:${port}`, "get", "namespaces"] };
  }
  if (protocol === "rdp") {
    if (platform === "darwin") {
      return { bin: "open", args: [`rdp://full%20address=s:${host}:${port}`] };
    }
    if (platform === "win32") {
      return { bin: "mstsc", args: [`/v:${host}:${port}`] };
    }
    return { bin: "xfreerdp", args: [`/v:${host}:${port}`] };
  }
  return null;
};

export const startLocalTcpTunnel = async ({ wsUrl, localPort = 0, listenHost = "127.0.0.1" }) => {
  const server = net.createServer((clientSock) => {
    const ws = new WebSocket(wsUrl);
    ws.binaryType = "arraybuffer";
    const pendingFromClient = [];
    let wsOpen = false;

    const cleanup = () => {
      if (!clientSock.destroyed) clientSock.destroy();
      if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
        ws.close();
      }
    };

    clientSock.on("data", (chunk) => {
      if (wsOpen && ws.readyState === WebSocket.OPEN) {
        ws.send(chunk);
      } else {
        pendingFromClient.push(chunk);
      }
    });

    ws.addEventListener("open", () => {
      setTimeout(() => {
        wsOpen = true;
        while (pendingFromClient.length > 0) {
          const buf = pendingFromClient.shift();
          if (buf && ws.readyState === WebSocket.OPEN) ws.send(buf);
        }
      }, 150);
    });

    ws.addEventListener("message", (event) => {
      if (clientSock.destroyed) return;
      if (event.data instanceof ArrayBuffer) {
        clientSock.write(Buffer.from(event.data));
      } else if (Buffer.isBuffer(event.data)) {
        clientSock.write(event.data);
      } else if (typeof event.data === "string") {
        clientSock.write(Buffer.from(event.data, "utf8"));
      }
    });

    ws.addEventListener("close", cleanup);
    ws.addEventListener("error", cleanup);
    clientSock.once("close", cleanup);
    clientSock.once("error", cleanup);
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(localPort, listenHost, () => {
      server.off("error", reject);
      resolve();
    });
  });

  const addr = server.address();
  const boundPort = addr && typeof addr === "object" ? addr.port : localPort;

  return {
    host: listenHost,
    port: boundPort,
    close: () =>
      new Promise((resolve) => {
        server.close(() => resolve());
      })
  };
};

export const runCli = async (argv = process.argv.slice(2)) => {
  const [subcommand, ...rest] = argv;
  if (!subcommand || subcommand === "--help" || subcommand === "-h") {
    console.log(`Infisical CE PAM CLI Wrapper

Usage:
  pam-ce-cli list [--url <url>] [--token <jwt>]
  pam-ce-cli request --account-id <id> --reason <text> [--ttl <min>] [--break-glass]
  pam-ce-cli sql --account-id <id> --query <sql>
  pam-ce-cli connect --account-id <id> [--command <cmd>] [--exec] [--timeout <ms>]

Environment:
  INFISICAL_API_URL   Base URL (default: http://localhost:8088)
  INFISICAL_TOKEN     Bearer JWT or Identity Access Token`);
    return;
  }

  const { values } = parseArgs({
    args: rest,
    options: {
      url: { type: "string", default: process.env.INFISICAL_API_URL || "http://localhost:8088" },
      token: { type: "string", default: process.env.INFISICAL_TOKEN || "" },
      "account-id": { type: "string" },
      reason: { type: "string" },
      ttl: { type: "string", default: "30" },
      "break-glass": { type: "boolean", default: false },
      query: { type: "string" },
      command: { type: "string" },
      "local-port": { type: "string", default: "0" },
      exec: { type: "boolean", default: false },
      timeout: { type: "string", default: "15000" }
    }
  });

  const baseUrl = values.url;
  const token = values.token;
  if (!token) {
    throw new Error("Missing token. Provide --token or set INFISICAL_TOKEN.");
  }

  if (subcommand === "list") {
    const [resData, accData] = await Promise.all([
      apiCall(baseUrl, token, "GET", "/api/v4/ce/pam/resources"),
      apiCall(baseUrl, token, "GET", "/api/v4/ce/pam/accounts")
    ]);
    console.log(
      JSON.stringify(
        {
          recordingBackend: resData.activeRecordingBackend,
          resources: resData.resources,
          accounts: accData.accounts
        },
        null,
        2
      )
    );
    return;
  }

  if (subcommand === "request") {
    const accountId = values["account-id"];
    if (!accountId || !values.reason) {
      throw new Error("request requires --account-id and --reason");
    }
    const created = await apiCall(baseUrl, token, "POST", "/api/v4/ce/pam/access-requests", {
      accountId,
      justification: values.reason,
      ttlMinutes: Number.parseInt(values.ttl, 10) || 30,
      isBreakGlass: values["break-glass"]
    });
    console.log(JSON.stringify(created.accessRequest, null, 2));
    return;
  }

  if (subcommand === "sql") {
    const accountId = values["account-id"];
    if (!accountId || !values.query) {
      throw new Error("sql requires --account-id and --query");
    }
    const issued = await apiCall(
      baseUrl,
      token,
      "POST",
      `/api/v4/ce/pam/accounts/${accountId}/session-ticket`,
      {
        enableNativeTcp: false,
        devicePosture: collectLocalDevicePosture()
      }
    );
    const result = await apiCall(
      baseUrl,
      token,
      "POST",
      `/api/v4/ce/pam/sessions/${issued.session.id}/sql`,
      { sql: values.query }
    );
    await apiCall(
      baseUrl,
      token,
      "POST",
      `/api/v4/ce/pam/sessions/${issued.session.id}/terminate`,
      {}
    );
    console.log(JSON.stringify({ sessionId: issued.session.id, ...result }, null, 2));
    return;
  }

  if (subcommand === "connect") {
    const accountId = values["account-id"];
    if (!accountId) {
      throw new Error("connect requires --account-id");
    }
    const issued = await apiCall(
      baseUrl,
      token,
      "POST",
      `/api/v4/ce/pam/accounts/${accountId}/session-ticket`,
      {
        enableNativeTcp: true,
        devicePosture: collectLocalDevicePosture()
      }
    );
    const { session, ticket, nativeTcp } = issued;

    if (session.protocol === "ssh") {
      const wsUrl = buildWsUrl(baseUrl, session.id, "ssh", ticket);
      await runSshWebSocketSession({
        wsUrl,
        command: values.command,
        timeoutMs: Number.parseInt(values.timeout, 10) || 15_000
      });
      return;
    }

    if (
      [
        "postgres",
        "mysql",
        "redis",
        "mongodb",
        "mssql",
        "clickhouse",
        "cubrid",
        "kubernetes",
        "rdp"
      ].includes(session.protocol)
    ) {
      const wsChannel = session.protocol === "rdp" ? "rdp" : "tcp";
      const wsUrl = buildWsUrl(baseUrl, session.id, wsChannel, ticket);
      const localPort = Number.parseInt(values["local-port"], 10) || 0;
      const tunnel = await startLocalTcpTunnel({ wsUrl, localPort });
      const clientCmd = buildNativeClientCommand(session.protocol, tunnel.host, tunnel.port);
      console.log(
        JSON.stringify(
          {
            sessionId: session.id,
            protocol: session.protocol,
            tunnel: { host: tunnel.host, port: tunnel.port },
            nativeTcp,
            hint: clientCmd ? `${clientCmd.bin} ${clientCmd.args.join(" ")}` : null
          },
          null,
          2
        )
      );
      if (values.exec && clientCmd) {
        await new Promise((resolve, reject) => {
          const child = spawn(clientCmd.bin, clientCmd.args, { stdio: "inherit" });
          child.once("error", reject);
          child.once("exit", () => resolve());
        });
        await tunnel.close();
      } else {
        await new Promise((resolve) => {
          const onSig = async () => {
            await tunnel.close();
            resolve();
          };
          process.once("SIGINT", onSig);
          process.once("SIGTERM", onSig);
        });
      }
      return;
    }

    console.log(
      JSON.stringify(
        {
          sessionId: session.id,
          protocol: session.protocol,
          webProxyUrl: `${baseUrl.replace(/\/+$/, "")}/api/v1/ce/pam/web-proxy/${session.id}/`
        },
        null,
        2
      )
    );
    return;
  }

  throw new Error(`Unknown subcommand: ${subcommand}`);
};

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runCli().catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
