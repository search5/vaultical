import dns, { LookupAddress } from "node:dns";
import net from "node:net";

import { Agent, fetch as undiciFetch } from "undici";

import { isBlockedAddress, readBodyWithLimit } from "./agent-vault-ce-security-fns";

type TLookupCallback = (err: NodeJS.ErrnoException | null, address: string | LookupAddress[], family?: number) => void;
type TLookupFn = (hostname: string, options: dns.LookupOptions, callback: TLookupCallback) => void;

export type TGuardedFetchOptions = {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  allowPrivateNetwork: boolean;
  timeoutMs: number;
  maxResponseBytes: number;
  lookup?: TLookupFn;
};

export type TGuardedFetchResult = {
  status: number;
  headers: Headers;
  text: string;
};

const createGuardedLookup = (allowPrivateNetwork: boolean, baseLookup: TLookupFn): TLookupFn => {
  return (hostname, options, callback) => {
    baseLookup(hostname, { ...options, all: true }, (err, addresses) => {
      if (err) {
        callback(err, "", 4);
        return;
      }
      const list = (Array.isArray(addresses) ? addresses : [{ address: addresses, family: 4 }]) as LookupAddress[];
      if (list.length === 0 || list.some((a) => isBlockedAddress(a.address, { allowPrivateNetwork }))) {
        callback(
          Object.assign(new Error(`Connection to '${hostname}' is blocked by the Agent Vault network policy.`), {
            code: "EAV_BLOCKED"
          }),
          "",
          4
        );
        return;
      }
      if (options.all) {
        callback(null, list);
        return;
      }
      callback(null, list[0].address, list[0].family);
    });
  };
};

// The address is judged where the socket is opened, so a hostname cannot resolve to a public address for a
// pre-check and a private one for the connection. Redirects are never followed (S1).
export const guardedFetch = async (url: string, opts: TGuardedFetchOptions): Promise<TGuardedFetchResult> => {
  const hostname = new URL(url).hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(hostname) !== 0 && isBlockedAddress(hostname, { allowPrivateNetwork: opts.allowPrivateNetwork })) {
    throw new Error("Connection blocked by the Agent Vault network policy.");
  }
  const baseLookup = opts.lookup ?? (dns.lookup as unknown as TLookupFn);
  const agent = new Agent({
    connect: {
      lookup: createGuardedLookup(opts.allowPrivateNetwork, baseLookup) as never,
      timeout: opts.timeoutMs
    },
    headersTimeout: opts.timeoutMs,
    bodyTimeout: opts.timeoutMs
  });
  try {
    const resp = await undiciFetch(url, {
      method: opts.method ?? "GET",
      headers: opts.headers,
      body: opts.body,
      redirect: "manual",
      dispatcher: agent,
      signal: AbortSignal.timeout(opts.timeoutMs)
    });
    const declared = Number(resp.headers.get("content-length") ?? "0");
    if (declared > opts.maxResponseBytes) {
      await resp.body?.cancel().catch(() => undefined);
      throw new Error(`Upstream response exceeds the ${opts.maxResponseBytes} byte limit.`);
    }
    const read = await readBodyWithLimit(resp.body as ReadableStream<Uint8Array> | null, opts.maxResponseBytes);
    if (!read.ok) throw new Error(`Upstream response exceeds the ${opts.maxResponseBytes} byte limit.`);
    return { status: resp.status, headers: resp.headers as unknown as Headers, text: read.text };
  } catch (err) {
    const { cause } = err as { cause?: { code?: string } };
    if (cause?.code === "EAV_BLOCKED") {
      throw new Error("Connection blocked by the Agent Vault network policy.");
    }
    throw err;
  } finally {
    await agent.close().catch(() => undefined);
  }
};
