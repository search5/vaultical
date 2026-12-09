import net from "node:net";
import Redis from "ioredis";
import { MongoClient } from "mongodb";
import mysql from "mysql2/promise";
import pg from "pg";
import ssh2 from "ssh2";
import tedious from "tedious";
import type WebSocket from "ws";

const { Client: PgClient } = pg;
const { Client: SshClient } = ssh2;
const { Connection: MssqlConnection, Request: MssqlRequest } = tedious;

import { BadRequestError } from "@app/lib/errors";

import { buildAsciicastV2 } from "./pam-ce-fns";
import { TPamAccountCredentials, TPamResourceRow } from "./pam-ce-types";

const CONNECT_TIMEOUT_MS = 5_000;

export const probeTcpPort = (host: string, port: number, timeoutMs = CONNECT_TIMEOUT_MS) =>
  new Promise<{ ok: boolean; latencyMs: number; message: string }>((resolve) => {
    const started = Date.now();
    const socket = net.createConnection({ host, port });
    let done = false;
    const finish = (ok: boolean, message: string) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve({ ok, latencyMs: Date.now() - started, message });
    };
    socket.setTimeout(timeoutMs);
    socket.once("connect", () => finish(true, `TCP connection to ${host}:${port} succeeded`));
    socket.once("timeout", () => finish(false, `Connection to ${host}:${port} timed out`));
    socket.once("error", (err) => finish(false, err.message));
  });

export const runResourceHeartbeat = async (
  resource: TPamResourceRow,
  account?: { username: string; credentials: TPamAccountCredentials }
): Promise<{ healthy: boolean; latencyMs: number; message: string }> => {
  const started = Date.now();
  try {
    if (resource.resourceType === "postgres" && account) {
      const database =
        typeof resource.connectionConfig.database === "string" &&
        resource.connectionConfig.database.trim()
          ? resource.connectionConfig.database.trim()
          : "postgres";
      const client = new PgClient({
        host: resource.host,
        port: resource.port,
        database,
        user: account.username,
        password: account.credentials.password,
        connectionTimeoutMillis: CONNECT_TIMEOUT_MS,
        ssl: resource.connectionConfig.ssl
          ? {
              rejectUnauthorized: resource.tlsRejectUnauthorized,
              ...(resource.caCert ? { ca: resource.caCert } : {})
            }
          : false
      });
      try {
        await client.connect();
        await client.query("SELECT 1");
        return {
          healthy: true,
          latencyMs: Date.now() - started,
          message: "PostgreSQL SELECT 1 succeeded"
        };
      } finally {
        await client.end().catch(() => {});
      }
    }

    if (resource.resourceType === "mysql" && account) {
      const database =
        typeof resource.connectionConfig.database === "string" &&
        resource.connectionConfig.database.trim()
          ? resource.connectionConfig.database.trim()
          : undefined;
      const conn = await mysql.createConnection({
        host: resource.host,
        port: resource.port,
        user: account.username,
        password: account.credentials.password,
        database,
        connectTimeout: CONNECT_TIMEOUT_MS
      });
      try {
        await conn.query("SELECT 1");
        return {
          healthy: true,
          latencyMs: Date.now() - started,
          message: "MySQL SELECT 1 succeeded"
        };
      } finally {
        await conn.end().catch(() => {});
      }
    }

    if (resource.resourceType === "redis") {
      const redis = new Redis({
        host: resource.host,
        port: resource.port,
        password: account?.credentials.password || account?.credentials.token || undefined,
        username: account?.username && account.username !== "default" ? account.username : undefined,
        connectTimeout: CONNECT_TIMEOUT_MS,
        lazyConnect: true,
        maxRetriesPerRequest: 1
      });
      try {
        await redis.connect();
        const pong = await redis.ping();
        return {
          healthy: pong === "PONG",
          latencyMs: Date.now() - started,
          message: `Redis PING -> ${pong}`
        };
      } finally {
        redis.disconnect();
      }
    }

    if (resource.resourceType === "mongodb" && account) {
      const database =
        typeof resource.connectionConfig.database === "string" &&
        resource.connectionConfig.database.trim()
          ? resource.connectionConfig.database.trim()
          : "admin";
      const auth =
        account.credentials.password
          ? `${encodeURIComponent(account.username)}:${encodeURIComponent(account.credentials.password)}@`
          : "";
      const uri = `mongodb://${auth}${resource.host}:${resource.port}/${database}?authSource=admin`;
      const client = new MongoClient(uri, { serverSelectionTimeoutMS: CONNECT_TIMEOUT_MS });
      try {
        await client.connect();
        await client.db(database).command({ ping: 1 });
        return {
          healthy: true,
          latencyMs: Date.now() - started,
          message: "MongoDB ping succeeded"
        };
      } finally {
        await client.close().catch(() => {});
      }
    }

    if (resource.resourceType === "clickhouse") {
      const scheme = resource.connectionConfig.scheme === "https" ? "https" : "http";
      const targetUrl = `${scheme}://${resource.host}:${resource.port}/ping`;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), CONNECT_TIMEOUT_MS);
      try {
        const resp = await fetch(targetUrl, { method: "GET", signal: controller.signal });
        const text = (await resp.text()).trim();
        return {
          healthy: resp.ok,
          latencyMs: Date.now() - started,
          message: `ClickHouse /ping (${resp.status}): ${text}`
        };
      } finally {
        clearTimeout(timer);
      }
    }

    if (resource.resourceType === "kubernetes") {
      const scheme = resource.connectionConfig.scheme === "http" ? "http" : "https";
      const targetUrl = `${scheme}://${resource.host}:${resource.port}/version`;
      const headers: Record<string, string> = {};
      const token = account?.credentials.token || account?.credentials.password;
      if (token) headers.Authorization = token.startsWith("Bearer ") ? token : `Bearer ${token}`;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), CONNECT_TIMEOUT_MS);
      try {
        const resp = await fetch(targetUrl, { method: "GET", headers, signal: controller.signal });
        return {
          healthy: resp.status < 500,
          latencyMs: Date.now() - started,
          message: `Kubernetes API /version HTTP ${resp.status}`
        };
      } finally {
        clearTimeout(timer);
      }
    }

    if (resource.resourceType === "web") {
      const scheme = resource.connectionConfig.scheme === "http" ? "http" : "https";
      const basePath =
        typeof resource.connectionConfig.basePath === "string"
          ? resource.connectionConfig.basePath
          : "/";
      const targetUrl = `${scheme}://${resource.host}:${resource.port}${basePath}`;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), CONNECT_TIMEOUT_MS);
      try {
        const resp = await fetch(targetUrl, { method: "GET", signal: controller.signal });
        return {
          healthy: resp.status < 500,
          latencyMs: Date.now() - started,
          message: `HTTP ${resp.status} from ${targetUrl}`
        };
      } finally {
        clearTimeout(timer);
      }
    }

    const tcp = await probeTcpPort(resource.host, resource.port);
    return { healthy: tcp.ok, latencyMs: tcp.latencyMs, message: tcp.message };
  } catch (err) {
    return {
      healthy: false,
      latencyMs: Date.now() - started,
      message: err instanceof Error ? err.message : "Heartbeat failed"
    };
  }
};

export const rotateTargetAccountPassword = async (
  resource: TPamResourceRow,
  username: string,
  currentCreds: TPamAccountCredentials,
  newPassword: string
): Promise<void> => {
  if (resource.resourceType === "postgres") {
    const database =
      typeof resource.connectionConfig.database === "string" &&
      resource.connectionConfig.database.trim()
        ? resource.connectionConfig.database.trim()
        : "postgres";
    const client = new PgClient({
      host: resource.host,
      port: resource.port,
      database,
      user: username,
      password: currentCreds.password,
      connectionTimeoutMillis: CONNECT_TIMEOUT_MS,
      ssl: resource.connectionConfig.ssl
        ? {
            rejectUnauthorized: resource.tlsRejectUnauthorized,
            ...(resource.caCert ? { ca: resource.caCert } : {})
          }
        : false
    });
    try {
      await client.connect();
      const quotedUser = `"${username.replace(/"/g, '""')}"`;
      const escapedPass = `'${newPassword.replace(/'/g, "''")}'`;
      await client.query(`ALTER ROLE ${quotedUser} WITH PASSWORD ${escapedPass}`);
    } finally {
      await client.end().catch(() => {});
    }
    return;
  }

  if (resource.resourceType === "mysql") {
    const conn = await mysql.createConnection({
      host: resource.host,
      port: resource.port,
      user: username,
      password: currentCreds.password,
      connectTimeout: CONNECT_TIMEOUT_MS
    });
    try {
      await conn.query("ALTER USER CURRENT_USER() IDENTIFIED BY ?", [newPassword]);
    } finally {
      await conn.end().catch(() => {});
    }
    return;
  }

  if (resource.resourceType === "mssql") {
    await new Promise<void>((resolve, reject) => {
      const conn = new MssqlConnection({
        server: resource.host,
        authentication: {
          type: "default",
          options: { userName: username, password: currentCreds.password || "" }
        },
        options: {
          port: resource.port,
          encrypt: Boolean(resource.connectionConfig.ssl),
          trustServerCertificate: !resource.tlsRejectUnauthorized,
          connectTimeout: CONNECT_TIMEOUT_MS
        }
      });
      conn.on("connect", (err) => {
        if (err) {
          reject(err);
          return;
        }
        const safeUser = username.replace(/]/g, "]]");
        const safePass = newPassword.replace(/'/g, "''");
        const req = new MssqlRequest(
          `ALTER LOGIN [${safeUser}] WITH PASSWORD = '${safePass}'`,
          (reqErr) => {
            conn.close();
            if (reqErr) reject(reqErr);
            else resolve();
          }
        );
        conn.execSql(req);
      });
      conn.connect();
    });
  }
};

export const executeBrokeredSqlQuery = async ({
  resource,
  username,
  credentials,
  sql
}: {
  resource: TPamResourceRow;
  username: string;
  credentials: TPamAccountCredentials;
  sql: string;
}): Promise<{ columns: string[]; rows: Record<string, unknown>[]; rowCount: number; durationMs: number }> => {
  const started = Date.now();
  if (resource.resourceType === "postgres") {
    const database =
      typeof resource.connectionConfig.database === "string" &&
      resource.connectionConfig.database.trim()
        ? resource.connectionConfig.database.trim()
        : "postgres";
    const client = new PgClient({
      host: resource.host,
      port: resource.port,
      database,
      user: username,
      password: credentials.password,
      connectionTimeoutMillis: CONNECT_TIMEOUT_MS,
      ssl: resource.connectionConfig.ssl
        ? {
            rejectUnauthorized: resource.tlsRejectUnauthorized,
            ...(resource.caCert ? { ca: resource.caCert } : {})
          }
        : false
    });
    try {
      await client.connect();
      const result = await client.query(sql);
      const columns = result.fields.map((f) => f.name);
      return {
        columns,
        rows: (result.rows as Record<string, unknown>[]).slice(0, 500),
        rowCount: result.rowCount ?? result.rows.length,
        durationMs: Date.now() - started
      };
    } finally {
      await client.end().catch(() => {});
    }
  }

  if (resource.resourceType === "mysql") {
    const database =
      typeof resource.connectionConfig.database === "string" &&
      resource.connectionConfig.database.trim()
        ? resource.connectionConfig.database.trim()
        : undefined;
    const conn = await mysql.createConnection({
      host: resource.host,
      port: resource.port,
      user: username,
      password: credentials.password,
      database,
      connectTimeout: CONNECT_TIMEOUT_MS
    });
    try {
      const [rows] = await conn.query(sql);
      const list = Array.isArray(rows) ? (rows as Record<string, unknown>[]) : [];
      const columns = list.length > 0 ? Object.keys(list[0]) : [];
      return {
        columns,
        rows: list.slice(0, 500),
        rowCount: list.length,
        durationMs: Date.now() - started
      };
    } finally {
      await conn.end().catch(() => {});
    }
  }

  if (resource.resourceType === "redis") {
    const redis = new Redis({
      host: resource.host,
      port: resource.port,
      password: credentials.password || credentials.token || undefined,
      username: username && username !== "default" ? username : undefined,
      connectTimeout: CONNECT_TIMEOUT_MS,
      lazyConnect: true,
      maxRetriesPerRequest: 1
    });
    try {
      await redis.connect();
      const parts = sql.trim().split(/\s+/).filter(Boolean);
      const [cmd, ...args] = parts;
      if (!cmd) throw new BadRequestError({ message: "Redis command is empty." });
      const reply = await redis.call(cmd, ...args);
      return {
        columns: ["command", "reply"],
        rows: [{ command: cmd.toUpperCase(), reply }],
        rowCount: 1,
        durationMs: Date.now() - started
      };
    } finally {
      redis.disconnect();
    }
  }

  if (resource.resourceType === "mongodb") {
    const database =
      typeof resource.connectionConfig.database === "string" &&
      resource.connectionConfig.database.trim()
        ? resource.connectionConfig.database.trim()
        : "admin";
    const auth =
      credentials.password
        ? `${encodeURIComponent(username)}:${encodeURIComponent(credentials.password)}@`
        : "";
    const uri = `mongodb://${auth}${resource.host}:${resource.port}/${database}?authSource=admin`;
    const client = new MongoClient(uri, { serverSelectionTimeoutMS: CONNECT_TIMEOUT_MS });
    try {
      await client.connect();
      const trimmed = sql.trim();
      const cmdDoc: Record<string, unknown> = trimmed.startsWith("{")
        ? (JSON.parse(trimmed) as Record<string, unknown>)
        : { ping: 1 };
      const resDoc = await client.db(database).command(cmdDoc);
      return {
        columns: Object.keys(resDoc),
        rows: [resDoc as Record<string, unknown>],
        rowCount: 1,
        durationMs: Date.now() - started
      };
    } finally {
      await client.close().catch(() => {});
    }
  }

  if (resource.resourceType === "mssql") {
    const database =
      typeof resource.connectionConfig.database === "string" &&
      resource.connectionConfig.database.trim()
        ? resource.connectionConfig.database.trim()
        : "master";
    const rows = await new Promise<Record<string, unknown>[]>((resolve, reject) => {
      const collected: Record<string, unknown>[] = [];
      const conn = new MssqlConnection({
        server: resource.host,
        authentication: {
          type: "default",
          options: { userName: username, password: credentials.password || "" }
        },
        options: {
          port: resource.port,
          database,
          encrypt: Boolean(resource.connectionConfig.ssl),
          trustServerCertificate: !resource.tlsRejectUnauthorized,
          connectTimeout: CONNECT_TIMEOUT_MS
        }
      });
      conn.on("connect", (err) => {
        if (err) {
          reject(err);
          return;
        }
        const req = new MssqlRequest(sql, (reqErr) => {
          conn.close();
          if (reqErr) reject(reqErr);
          else resolve(collected);
        });
        req.on("row", (columns: Array<{ metadata?: { colName?: string }; value?: unknown }>) => {
          const rowObj: Record<string, unknown> = {};
          for (const col of columns) {
            const colName = col.metadata?.colName || "col";
            rowObj[colName] = col.value;
          }
          if (collected.length < 500) collected.push(rowObj);
        });
        conn.execSql(req);
      });
      conn.connect();
    });
    const columns = rows.length > 0 ? Object.keys(rows[0]) : [];
    return { columns, rows, rowCount: rows.length, durationMs: Date.now() - started };
  }

  if (resource.resourceType === "clickhouse") {
    const scheme = resource.connectionConfig.scheme === "https" ? "https" : "http";
    const database =
      typeof resource.connectionConfig.database === "string" &&
      resource.connectionConfig.database.trim()
        ? resource.connectionConfig.database.trim()
        : "default";
    const url = `${scheme}://${resource.host}:${resource.port}/?database=${encodeURIComponent(database)}&default_format=JSON`;
    const headers: Record<string, string> = { "X-ClickHouse-User": username };
    if (credentials.password) headers["X-ClickHouse-Key"] = credentials.password;
    const resp = await fetch(url, { method: "POST", headers, body: sql });
    const text = await resp.text();
    if (!resp.ok) {
      throw new BadRequestError({ message: `ClickHouse query failed (${resp.status}): ${text}` });
    }
    const parsed = JSON.parse(text) as {
      meta?: Array<{ name: string }>;
      data?: Record<string, unknown>[];
      rows?: number;
    };
    const dataRows = Array.isArray(parsed.data) ? parsed.data.slice(0, 500) : [];
    const columns = parsed.meta ? parsed.meta.map((m) => m.name) : [];
    return {
      columns,
      rows: dataRows,
      rowCount: parsed.rows ?? dataRows.length,
      durationMs: Date.now() - started
    };
  }

  if (resource.resourceType === "cubrid") {
    const httpUrl =
      typeof resource.connectionConfig.httpUrl === "string"
        ? resource.connectionConfig.httpUrl.trim()
        : "";
    if (httpUrl) {
      const encoded = Buffer.from(`${username}:${credentials.password || ""}`, "utf8").toString(
        "base64"
      );
      const resp = await fetch(httpUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Basic ${encoded}`
        },
        body: JSON.stringify({
          database: resource.connectionConfig.database || "demodb",
          sql
        })
      });
      const text = await resp.text();
      if (!resp.ok) {
        throw new BadRequestError({ message: `CUBRID query failed (${resp.status}): ${text}` });
      }
      return {
        columns: ["result"],
        rows: [{ result: text }],
        rowCount: 1,
        durationMs: Date.now() - started
      };
    }
    const tcp = await probeTcpPort(resource.host, resource.port);
    if (!tcp.ok) {
      throw new BadRequestError({ message: `CUBRID broker unreachable: ${tcp.message}` });
    }
    return {
      columns: ["broker", "status", "hint"],
      rows: [
        {
          broker: `${resource.host}:${resource.port}`,
          status: "reachable",
          hint: "Use pam-ce-cli connect --exec for native csql TCP-over-WebSocket sessions, or set connectionConfig.httpUrl for HTTP SQL execution."
        }
      ],
      rowCount: 1,
      durationMs: Date.now() - started
    };
  }

  if (resource.resourceType === "kubernetes") {
    const scheme = resource.connectionConfig.scheme === "http" ? "http" : "https";
    const parts = sql.trim().split(/\s+/);
    const hasMethod = ["GET", "POST", "PUT", "PATCH", "DELETE"].includes(
      (parts[0] || "").toUpperCase()
    );
    const method = hasMethod ? parts[0].toUpperCase() : "GET";
    const apiPath = hasMethod ? parts[1] || "/version" : parts[0] || "/version";
    const normalizedPath = apiPath.startsWith("/") ? apiPath : `/${apiPath}`;
    const url = `${scheme}://${resource.host}:${resource.port}${normalizedPath}`;
    const headers: Record<string, string> = { Accept: "application/json" };
    const token = credentials.token || credentials.password;
    if (token) headers.Authorization = token.startsWith("Bearer ") ? token : `Bearer ${token}`;
    const resp = await fetch(url, { method, headers });
    const text = await resp.text();
    let parsed: unknown = text;
    try {
      parsed = JSON.parse(text);
    } catch {
      // keep raw text
    }
    return {
      columns: ["status", "path", "response"],
      rows: [{ status: resp.status, path: normalizedPath, response: parsed }],
      rowCount: 1,
      durationMs: Date.now() - started
    };
  }

  throw new BadRequestError({
    message: `SQL query execution is not supported for resource type '${resource.resourceType}'.`
  });
};

export type TPamSchemaItem = {
  schema: string;
  name: string;
  kind: "table" | "collection" | "keyspace" | "view";
  sampleQuery: string;
};

export const inspectSessionSchema = async ({
  resource,
  username,
  credentials
}: {
  resource: TPamResourceRow;
  username: string;
  credentials: TPamAccountCredentials;
}): Promise<{ items: TPamSchemaItem[] }> => {
  if (resource.resourceType === "postgres") {
    const res = await executeBrokeredSqlQuery({
      resource,
      username,
      credentials,
      sql: "SELECT table_schema, table_name, table_type FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog','information_schema') ORDER BY table_schema, table_name LIMIT 100;"
    });
    return {
      items: res.rows.map((r) => {
        const schema = String(r.table_schema || "public");
        const name = String(r.table_name || "");
        return {
          schema,
          name,
          kind: String(r.table_type || "").includes("VIEW") ? "view" : "table",
          sampleQuery: `SELECT * FROM "${schema}"."${name}" LIMIT 25;`
        };
      })
    };
  }
  if (resource.resourceType === "mysql") {
    const res = await executeBrokeredSqlQuery({
      resource,
      username,
      credentials,
      sql: "SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE FROM information_schema.tables WHERE TABLE_SCHEMA NOT IN ('mysql','information_schema','performance_schema','sys') ORDER BY TABLE_SCHEMA, TABLE_NAME LIMIT 100;"
    });
    return {
      items: res.rows.map((r) => {
        const schema = String(r.TABLE_SCHEMA || "default");
        const name = String(r.TABLE_NAME || "");
        return {
          schema,
          name,
          kind: String(r.TABLE_TYPE || "").includes("VIEW") ? "view" : "table",
          sampleQuery: `SELECT * FROM \`${schema}\`.\`${name}\` LIMIT 25;`
        };
      })
    };
  }
  if (resource.resourceType === "clickhouse") {
    const res = await executeBrokeredSqlQuery({
      resource,
      username,
      credentials,
      sql: "SELECT database, name FROM system.tables WHERE database NOT IN ('system','INFORMATION_SCHEMA','information_schema') LIMIT 100"
    });
    return {
      items: res.rows.map((r) => {
        const schema = String(r.database || "default");
        const name = String(r.name || "");
        return {
          schema,
          name,
          kind: "table",
          sampleQuery: `SELECT * FROM ${schema}.${name} LIMIT 25`
        };
      })
    };
  }
  if (resource.resourceType === "mssql") {
    const res = await executeBrokeredSqlQuery({
      resource,
      username,
      credentials,
      sql: "SELECT TOP 100 TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE FROM INFORMATION_SCHEMA.TABLES ORDER BY TABLE_SCHEMA, TABLE_NAME;"
    });
    return {
      items: res.rows.map((r) => {
        const schema = String(r.TABLE_SCHEMA || "dbo");
        const name = String(r.TABLE_NAME || "");
        return {
          schema,
          name,
          kind: String(r.TABLE_TYPE || "").includes("VIEW") ? "view" : "table",
          sampleQuery: `SELECT TOP 25 * FROM [${schema}].[${name}];`
        };
      })
    };
  }
  if (resource.resourceType === "mongodb") {
    const res = await executeBrokeredSqlQuery({
      resource,
      username,
      credentials,
      sql: '{"listCollections": 1}'
    });
    const cursor = (res.rows[0] as { cursor?: { firstBatch?: Array<{ name?: string }> } })?.cursor;
    const cols = cursor?.firstBatch ?? [];
    return {
      items: cols.map((c) => ({
        schema: String(resource.connectionConfig.database || "admin"),
        name: String(c.name || ""),
        kind: "collection",
        sampleQuery: JSON.stringify({ find: c.name, limit: 25 })
      }))
    };
  }
  if (resource.resourceType === "redis") {
    return {
      items: [
        { schema: "redis", name: "INFO keyspace", kind: "keyspace", sampleQuery: "INFO keyspace" },
        { schema: "redis", name: "DBSIZE", kind: "keyspace", sampleQuery: "DBSIZE" },
        { schema: "redis", name: "PING", kind: "keyspace", sampleQuery: "PING" }
      ]
    };
  }
  return { items: [] };
};

export const proxyWebSessionRequest = async ({
  resource,
  username,
  credentials,
  method,
  subPath,
  body,
  contentType
}: {
  resource: TPamResourceRow;
  username: string;
  credentials: TPamAccountCredentials;
  method: string;
  subPath: string;
  body?: string;
  contentType?: string;
}): Promise<{ status: number; contentType: string; body: string }> => {
  const scheme = resource.connectionConfig.scheme === "http" ? "http" : "https";
  const basePath =
    typeof resource.connectionConfig.basePath === "string"
      ? resource.connectionConfig.basePath.replace(/\/+$/, "")
      : "";
  const cleanSub = subPath.startsWith("/") ? subPath : `/${subPath}`;
  const targetUrl = `${scheme}://${resource.host}:${resource.port}${basePath}${cleanSub}`;

  const headers: Record<string, string> = {};
  if (contentType) headers["Content-Type"] = contentType;
  if (credentials.token) {
    const headerName = credentials.headerName || "Authorization";
    headers[headerName] =
      headerName.toLowerCase() === "authorization" && !credentials.token.startsWith("Bearer ")
        ? `Bearer ${credentials.token}`
        : credentials.token;
  } else if (credentials.password) {
    const encoded = Buffer.from(`${username}:${credentials.password}`, "utf8").toString("base64");
    headers.Authorization = `Basic ${encoded}`;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15_000);
  try {
    const resp = await fetch(targetUrl, {
      method,
      headers,
      body: method !== "GET" && method !== "HEAD" ? body : undefined,
      signal: controller.signal
    });
    const text = await resp.text();
    return {
      status: resp.status,
      contentType: resp.headers.get("content-type") || "text/plain; charset=utf-8",
      body: text
    };
  } finally {
    clearTimeout(timer);
  }
};

export const createPamSessionBrokerRuntime = () => {
  const activeServers = new Map<string, net.Server>();
  const activeSockets = new Map<string, Set<net.Socket>>();
  const activeWebSockets = new Map<string, Set<WebSocket>>();

  const trackSocket = (sessionId: string, sock: net.Socket) => {
    const set = activeSockets.get(sessionId) ?? new Set<net.Socket>();
    set.add(sock);
    activeSockets.set(sessionId, set);
    sock.once("close", () => {
      set.delete(sock);
    });
  };

  const trackWebSocket = (sessionId: string, ws: WebSocket) => {
    const set = activeWebSockets.get(sessionId) ?? new Set<WebSocket>();
    set.add(ws);
    activeWebSockets.set(sessionId, set);
    ws.once("close", () => {
      set.delete(ws);
    });
  };

  const terminateSessionRuntime = (sessionId: string) => {
    const server = activeServers.get(sessionId);
    if (server) {
      server.close();
      activeServers.delete(sessionId);
    }
    const sockets = activeSockets.get(sessionId);
    if (sockets) {
      for (const sock of sockets) {
        sock.destroy();
      }
      activeSockets.delete(sessionId);
    }
    const webSockets = activeWebSockets.get(sessionId);
    if (webSockets) {
      for (const ws of webSockets) {
        try {
          ws.close(1008, "Session terminated by administrator");
        } catch {
          // ignore
        }
      }
      activeWebSockets.delete(sessionId);
    }
  };

  // Step 2B: Native TCP proxy listener for local psql/mysql/ssh clients
  const openNativeTcpProxy = async ({
    sessionId,
    targetHost,
    targetPort,
    expiresAt,
    onDataActivity
  }: {
    sessionId: string;
    targetHost: string;
    targetPort: number;
    expiresAt: Date;
    onDataActivity?: (bytes: number) => void;
  }): Promise<{ listenHost: string; listenPort: number }> => {
    const existing = activeServers.get(sessionId);
    if (existing) {
      const addr = existing.address();
      if (addr && typeof addr === "object") {
        return { listenHost: "127.0.0.1", listenPort: addr.port };
      }
    }

    const server = net.createServer((clientSock) => {
      if (Date.now() >= expiresAt.getTime()) {
        clientSock.destroy();
        return;
      }
      trackSocket(sessionId, clientSock);
      const upstreamSock = net.createConnection({ host: targetHost, port: targetPort });
      trackSocket(sessionId, upstreamSock);

      clientSock.on("data", (chunk: Buffer) => {
        onDataActivity?.(chunk.length);
      });
      clientSock.pipe(upstreamSock);
      upstreamSock.pipe(clientSock);

      const teardown = () => {
        clientSock.destroy();
        upstreamSock.destroy();
      };
      clientSock.once("error", teardown);
      upstreamSock.once("error", teardown);
      clientSock.once("close", teardown);
      upstreamSock.once("close", teardown);
    });

    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => {
        server.off("error", reject);
        resolve();
      });
    });

    activeServers.set(sessionId, server);
    const addr = server.address();
    const listenPort = addr && typeof addr === "object" ? addr.port : 0;

    const ttlMs = Math.max(1000, expiresAt.getTime() - Date.now());
    const timer = setTimeout(() => {
      terminateSessionRuntime(sessionId);
    }, ttlMs);
    timer.unref();

    return { listenHost: "127.0.0.1", listenPort };
  };

  // Step 2A / Phase 3: WebSocket SSH terminal bridge with asciicast v2 capture
  const attachWebSocketSshSession = ({
    sessionId,
    ws,
    resource,
    username,
    credentials,
    onRecordingComplete
  }: {
    sessionId: string;
    ws: WebSocket;
    resource: TPamResourceRow;
    username: string;
    credentials: TPamAccountCredentials;
    onRecordingComplete: (asciicast: string, durationMs: number) => Promise<void>;
  }) => {
    trackWebSocket(sessionId, ws);
    const ssh = new SshClient();
    const startedAt = Date.now();
    const events: Array<{ timeSec: number; stream: "o" | "i"; data: string }> = [];
    const pendingInputs: string[] = [];
    let activeStream: {
      write: (data: string) => boolean;
      end: () => unknown;
      setWindow: (rows: number, cols: number, height: number, width: number) => void;
    } | null = null;
    let recordingSaved = false;
    const persistRecordingOnce = () => {
      if (recordingSaved) return;
      recordingSaved = true;
      const cast = buildAsciicastV2(events);
      void onRecordingComplete(cast, Date.now() - startedAt);
    };

    const handleClientText = (text: string) => {
      if (text.startsWith("{") && text.includes('"type":"resize"')) {
        try {
          const parsed = JSON.parse(text) as { type?: string; cols?: number; rows?: number };
          if (
            parsed.type === "resize" &&
            typeof parsed.cols === "number" &&
            typeof parsed.rows === "number"
          ) {
            activeStream?.setWindow(
              Math.max(10, Math.min(200, Math.floor(parsed.rows))),
              Math.max(20, Math.min(400, Math.floor(parsed.cols))),
              0,
              0
            );
            return;
          }
        } catch {
          // treat as normal terminal input
        }
      }
      events.push({ timeSec: (Date.now() - startedAt) / 1000, stream: "i", data: text });
      if (activeStream) {
        activeStream.write(text);
      } else {
        pendingInputs.push(text);
      }
    };

    ws.on("message", (raw) => {
      handleClientText(String(raw));
    });

    ws.on("close", () => {
      activeStream?.end();
      ssh.end();
      persistRecordingOnce();
    });

    ssh.on("ready", () => {
      ssh.shell({ term: "xterm-256color", cols: 120, rows: 36 }, (err, stream) => {
        if (err) {
          ws.send(JSON.stringify({ type: "error", message: err.message }));
          ws.close();
          return;
        }
        activeStream = stream;
        while (pendingInputs.length > 0) {
          const queued = pendingInputs.shift();
          if (queued) stream.write(queued);
        }
        stream.on("data", (chunk: Buffer) => {
          const text = chunk.toString("utf8");
          events.push({ timeSec: (Date.now() - startedAt) / 1000, stream: "o", data: text });
          if (ws.readyState === ws.OPEN) {
            ws.send(text);
          }
        });
        stream.on("close", () => {
          ssh.end();
          if (ws.readyState === ws.OPEN) ws.close();
          persistRecordingOnce();
        });
      });
    });

    ssh.on("error", (err) => {
      if (ws.readyState === ws.OPEN) {
        ws.send(JSON.stringify({ type: "error", message: err.message }));
        ws.close();
      }
    });

    ssh.connect({
      host: resource.host,
      port: resource.port,
      username,
      password: credentials.password,
      privateKey: credentials.privateKey,
      passphrase: credentials.passphrase,
      readyTimeout: CONNECT_TIMEOUT_MS,
      algorithms: {
        serverHostKey: ["rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"]
      }
    });
  };

  // Phase 2B / Phase 3: Binary TCP-over-WebSocket tunnel (PostgreSQL, MySQL, RDP, generic TCP)
  const attachWebSocketTcpTunnel = ({
    sessionId,
    ws,
    resource
  }: {
    sessionId: string;
    ws: WebSocket;
    resource: TPamResourceRow;
  }) => {
    trackWebSocket(sessionId, ws);
    const tcp = net.createConnection({ host: resource.host, port: resource.port });
    trackSocket(sessionId, tcp);
    const pendingChunks: Buffer[] = [];
    let connected = false;

    const toBuffer = (data: unknown): Buffer => {
      if (Buffer.isBuffer(data)) return data;
      if (data instanceof ArrayBuffer) return Buffer.from(data);
      if (Array.isArray(data)) {
        return Buffer.concat(data.map((d) => (Buffer.isBuffer(d) ? d : Buffer.from(String(d)))));
      }
      return Buffer.from(String(data));
    };

    ws.on("message", (data) => {
      const buf = toBuffer(data);
      if (connected) {
        tcp.write(buf);
      } else {
        pendingChunks.push(buf);
      }
    });

    tcp.on("connect", () => {
      connected = true;
      while (pendingChunks.length > 0) {
        const chunk = pendingChunks.shift();
        if (chunk) tcp.write(chunk);
      }
    });

    tcp.on("data", (chunk) => {
      if (ws.readyState === ws.OPEN) ws.send(chunk);
    });
    tcp.on("error", (err) => {
      if (ws.readyState === ws.OPEN) {
        ws.send(JSON.stringify({ type: "error", message: err.message }));
        ws.close();
      }
    });
    tcp.on("close", () => {
      if (ws.readyState === ws.OPEN) ws.close();
    });
    ws.on("close", () => {
      tcp.destroy();
    });
  };

  // Phase 3: WebSocket RDP TCP gateway bridge (pairs with wasm/ironrdp-decoder or native RDP CLI tunnel)
  const attachWebSocketRdpSession = attachWebSocketTcpTunnel;

  return {
    openNativeTcpProxy,
    attachWebSocketSshSession,
    attachWebSocketRdpSession,
    attachWebSocketTcpTunnel,
    terminateSessionRuntime
  };
};
