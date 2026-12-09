#!/usr/bin/env node
import http from "node:http";
import net from "node:net";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

export const buildProxyUrl = (baseUrl, credentialSlug, path = "/") => {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  const cleanPath = path.startsWith("/") ? path : `/${path}`;
  return `${cleanBase}/api/v4/ce/agent-vault/proxy/${encodeURIComponent(credentialSlug)}${cleanPath}`;
};

export const buildSkillExecuteUrl = (baseUrl, skillName) => {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  return `${cleanBase}/api/v4/ce/agent-vault/proxy/skills/${encodeURIComponent(skillName)}/execute`;
};

export const executeSkillCall = async ({
  baseUrl,
  sessionToken,
  skillName,
  args = {},
  body,
  headers = {}
}) => {
  const res = await fetch(buildSkillExecuteUrl(baseUrl, skillName), {
    method: "POST",
    headers: {
      Authorization: `Bearer ${sessionToken}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      args,
      body,
      headers
    })
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = { raw: text };
  }
  if (!res.ok) {
    throw new Error(`Agent Vault skill failed (${res.status}): ${json?.message || text}`);
  }
  return json;
};

export const createProjectSession = async ({
  baseUrl,
  token,
  projectId,
  bundleId,
  name = "CLI Session",
  ttlMinutes = 60
}) => {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  const res = await fetch(`${cleanBase}/api/v4/ce/agent-vault/projects/${projectId}/sessions`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      name,
      ttlMinutes,
      bundleIds: bundleId ? [bundleId] : []
    })
  });
  const text = await res.text();
  const json = text ? JSON.parse(text) : null;
  if (!res.ok) {
    throw new Error(`Agent Vault session create failed (${res.status}): ${json?.message || text}`);
  }
  return json;
};

export const revokeProjectSession = async ({ baseUrl, token, projectId, sessionId }) => {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  const res = await fetch(
    `${cleanBase}/api/v4/ce/agent-vault/projects/${projectId}/sessions/${sessionId}`,
    {
      method: "DELETE",
      headers: { Authorization: `Bearer ${token}` }
    }
  );
  if (!res.ok) {
    throw new Error(`Agent Vault session revoke failed (${res.status})`);
  }
  return { revoked: true };
};

export const listProjectResources = async ({ baseUrl, token, projectId }) => {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  const headers = { Authorization: `Bearer ${token}` };
  const fetchJson = async (suffix) => {
    const res = await fetch(`${cleanBase}/api/v4/ce/agent-vault/projects/${projectId}/${suffix}`, {
      headers
    });
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = { raw: text };
    }
    if (!res.ok) {
      throw new Error(`Agent Vault list ${suffix} failed (${res.status}): ${json?.message || text}`);
    }
    return json;
  };
  const [credentialsRes, bundlesRes, skillsRes] = await Promise.all([
    fetchJson("credentials"),
    fetchJson("access-bundles"),
    fetchJson("skills")
  ]);
  return {
    credentials: credentialsRes.credentials || [],
    accessBundles: bundlesRes.accessBundles || [],
    skills: skillsRes.skills || []
  };
};

export const executeBrokeredCall = async ({
  baseUrl,
  sessionToken,
  credentialSlug,
  method = "GET",
  path = "/",
  targetUrl,
  headers = {},
  body
}) => {
  const res = await fetch(`${baseUrl.replace(/\/+$/, "")}/api/v4/ce/agent-vault/proxy/execute`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${sessionToken}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      credentialSlug,
      method,
      path,
      targetUrl,
      headers,
      body
    })
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = { raw: text };
  }
  if (!res.ok) {
    throw new Error(`Agent Vault proxy failed (${res.status}): ${json?.message || text}`);
  }
  return json;
};

export const startLocalBrokerProxy = async ({
  baseUrl,
  sessionToken,
  credentialSlug,
  port = 0,
  host = "127.0.0.1"
}) => {
  const server = http.createServer(async (req, res) => {
    try {
      const chunks = [];
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const rawBody = chunks.length > 0 ? Buffer.concat(chunks).toString("utf8") : undefined;
      const result = await executeBrokeredCall({
        baseUrl,
        sessionToken,
        credentialSlug,
        method: req.method || "GET",
        path: req.url || "/",
        headers: {
          ...(req.headers["content-type"]
            ? { "Content-Type": String(req.headers["content-type"]) }
            : {})
        },
        body: rawBody
      });
      res.writeHead(result.status || 200, {
        "Content-Type": result.contentType || "application/json"
      });
      res.end(result.body || "");
    } catch (err) {
      res.writeHead(502, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          error: err instanceof Error ? err.message : "Agent Vault proxy error"
        })
      );
    }
  });

  server.on("connect", (req, clientSocket, head) => {
    const [targetHost, targetPortRaw] = (req.url || "").split(":");
    const targetPort = Number.parseInt(targetPortRaw || "443", 10) || 443;
    const upstream = net.connect(targetPort, targetHost, () => {
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head && head.length > 0) upstream.write(head);
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    });
    upstream.on("error", () => {
      clientSocket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
    });
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      server.off("error", reject);
      resolve();
    });
  });

  const addr = server.address();
  const boundPort = addr && typeof addr === "object" ? addr.port : port;
  return {
    host,
    port: boundPort,
    url: `http://${host}:${boundPort}`,
    close: () =>
      new Promise((resolve) => {
        server.close(() => resolve());
      })
  };
};

export const runCli = async (argv = process.argv.slice(2)) => {
  const [subcommand, ...rest] = argv;
  if (!subcommand || subcommand === "--help" || subcommand === "-h") {
    console.log(`Infisical CE Agent Vault CLI & Local Proxy Wrapper

Usage:
  agent-vault-ce-cli exec --credential <slug> [--method GET] [--path /v1/models] [--body <json>]
  agent-vault-ce-cli serve --credential <slug> [--port 18080]
  agent-vault-ce-cli skill --name <skillName> [--args '{"id":"1"}'] [--body '{"password":"{{credential.password}}"}']
  agent-vault-ce-cli list --project-id <projectId> --token <jwt>
  agent-vault-ce-cli session create --project-id <projectId> [--bundle <bundleId>] [--ttl 60] --token <jwt>
  agent-vault-ce-cli session list --project-id <projectId> --token <jwt>
  agent-vault-ce-cli session revoke --project-id <projectId> --session-id <sessionId> --token <jwt>

Environment:
  INFISICAL_API_URL          Base URL (default: http://localhost:8088)
  AGENT_VAULT_SESSION_TOKEN  Agent Session Token (av_sess_...)
  INFISICAL_AUTH_TOKEN       JWT for 'list' subcommand`);
    return;
  }

  const { values } = parseArgs({
    args: rest,
    options: {
      url: { type: "string", default: process.env.INFISICAL_API_URL || "http://localhost:8088" },
      token: {
        type: "string",
        default: process.env.AGENT_VAULT_SESSION_TOKEN || process.env.INFISICAL_AUTH_TOKEN || ""
      },
      credential: { type: "string" },
      "project-id": { type: "string" },
      bundle: { type: "string" },
      "session-id": { type: "string" },
      ttl: { type: "string", default: "60" },
      name: { type: "string" },
      args: { type: "string" },
      method: { type: "string", default: "GET" },
      path: { type: "string", default: "/" },
      "target-url": { type: "string" },
      body: { type: "string" },
      port: { type: "string", default: "18080" }
    }
  });

  if (subcommand === "session") {
    const action = rest[0];
    if (!values.token || !values["project-id"]) {
      throw new Error("Missing --project-id <id> or --token <jwt>.");
    }
    if (action === "create") {
      const out = await createProjectSession({
        baseUrl: values.url,
        token: values.token,
        projectId: values["project-id"],
        bundleId: values.bundle,
        name: values.name || "CLI Session",
        ttlMinutes: Number.parseInt(values.ttl, 10) || 60
      });
      console.log(JSON.stringify(out, null, 2));
      return;
    }
    if (action === "list") {
      const resp = await fetch(
        `${values.url.replace(/\/$/, "")}/api/v1/ce/agent-vault/projects/${encodeURIComponent(values["project-id"])}/sessions`,
        { headers: { Authorization: `Bearer ${values.token}` } }
      );
      if (!resp.ok) throw new Error(`HTTP ${resp.status}: ${await resp.text()}`);
      console.log(JSON.stringify(await resp.json(), null, 2));
      return;
    }
    if (action === "revoke") {
      if (!values["session-id"]) throw new Error("Missing --session-id <id>.");
      const out = await revokeProjectSession({
        baseUrl: values.url,
        token: values.token,
        projectId: values["project-id"],
        sessionId: values["session-id"]
      });
      console.log(JSON.stringify(out, null, 2));
      return;
    }
    throw new Error(`Unknown session action: ${action}`);
  }

  if (subcommand === "list") {
    if (!values.token) {
      throw new Error("Missing auth token. Set INFISICAL_AUTH_TOKEN or pass --token.");
    }
    if (!values["project-id"]) {
      throw new Error("Missing --project-id <projectId>.");
    }
    const out = await listProjectResources({
      baseUrl: values.url,
      token: values.token,
      projectId: values["project-id"]
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (subcommand === "skill") {
    if (!values.token) {
      throw new Error("Missing session token. Set AGENT_VAULT_SESSION_TOKEN or pass --token.");
    }
    if (!values.name) {
      throw new Error("Missing --name <skillName>.");
    }
    const parsedArgs = values.args ? JSON.parse(values.args) : {};
    const out = await executeSkillCall({
      baseUrl: values.url,
      sessionToken: values.token,
      skillName: values.name,
      args: parsedArgs,
      body: values.body
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (!values.token) {
    throw new Error("Missing session token. Set AGENT_VAULT_SESSION_TOKEN or pass --token.");
  }
  if (!values.credential) {
    throw new Error("Missing --credential <slug>.");
  }

  if (subcommand === "exec") {
    const out = await executeBrokeredCall({
      baseUrl: values.url,
      sessionToken: values.token,
      credentialSlug: values.credential,
      method: values.method,
      path: values.path,
      targetUrl: values["target-url"],
      body: values.body
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (subcommand === "serve") {
    const proxy = await startLocalBrokerProxy({
      baseUrl: values.url,
      sessionToken: values.token,
      credentialSlug: values.credential,
      port: Number.parseInt(values.port, 10) || 18080
    });
    console.log(
      JSON.stringify(
        {
          listening: proxy.url,
          credentialSlug: values.credential,
          hint: `OPENAI_BASE_URL=${proxy.url} OPENAI_API_KEY=brokered`
        },
        null,
        2
      )
    );
    await new Promise((resolve) => {
      const stop = async () => {
        await proxy.close();
        resolve();
      };
      process.once("SIGINT", stop);
      process.once("SIGTERM", stop);
    });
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
