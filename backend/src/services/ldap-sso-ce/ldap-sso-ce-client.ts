import ldap, { SearchEntry } from "@infisical/ldapjs";

import {
  TLdapClientAdapter,
  TLdapClientConnectionOptions,
  TLdapClientSession,
  TLdapSearchEntry
} from "./ldap-sso-ce-types";

const DEFAULT_CONNECT_TIMEOUT_MS = 5_000;
const DEFAULT_REQUEST_TIMEOUT_MS = 10_000;

const parseSearchEntry = (entry: SearchEntry): TLdapSearchEntry => {
  const { pojo } = entry;
  const dn = pojo?.objectName || entry.dn?.toString() || "";
  const attributes: Record<string, string | string[]> = {};

  if (pojo && Array.isArray(pojo.attributes)) {
    for (const attr of pojo.attributes) {
      const key = attr.type;
      const values = Array.isArray(attr.values) ? attr.values.map(String) : [];
      if (values.length === 1) {
        const [first] = values;
        attributes[key] = first;
      } else if (values.length > 1) {
        attributes[key] = values;
      }
    }
  } else if (Array.isArray(entry.attributes)) {
    for (const attr of entry.attributes) {
      const key = attr.type;
      const values = Array.isArray(attr.values) ? attr.values.map(String) : [];
      if (values.length === 1) {
        const [first] = values;
        attributes[key] = first;
      } else if (values.length > 1) {
        attributes[key] = values;
      }
    }
  }

  return { dn, attributes };
};

export const createLdapJsClientAdapter = (): TLdapClientAdapter => ({
  connect: async (options: TLdapClientConnectionOptions): Promise<TLdapClientSession> => {
    const tlsOptions: Record<string, unknown> = {
      rejectUnauthorized: options.tlsRejectUnauthorized ?? true
    };
    if (options.caCert) {
      tlsOptions.ca = [options.caCert];
    }

    const client = ldap.createClient({
      url: options.url,
      connectTimeout: options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS,
      timeout: options.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS,
      reconnect: false,
      tlsOptions
    });

    await new Promise<void>((resolve, reject) => {
      let settled = false;
      const cleanup = (onConnectFn: () => void, onErrorFn: (err: Error) => void) => {
        client.off("connect", onConnectFn);
        client.off("error", onErrorFn);
        client.off("connectError", onErrorFn);
      };
      let onConnect: () => void = () => {};
      const onError = (err: Error) => {
        if (settled) return;
        settled = true;
        cleanup(onConnect, onError);
        try {
          client.destroy();
        } catch {
          // ignore destroy errors during failed connect
        }
        reject(err);
      };
      onConnect = () => {
        if (settled) return;
        settled = true;
        cleanup(onConnect, onError);
        resolve();
      };
      client.once("connect", onConnect);
      client.once("error", onError);
      client.once("connectError", onError);
    });

    // Prevent unhandled error events after connection is established
    client.on("error", () => {});

    return {
      bind: (dn: string, password: string) =>
        new Promise<void>((resolve, reject) => {
          client.bind(dn, password, (err) => {
            if (err) {
              reject(err);
              return;
            }
            resolve();
          });
        }),
      search: (base, searchOptions) =>
        new Promise<TLdapSearchEntry[]>((resolve, reject) => {
          const entries: TLdapSearchEntry[] = [];
          client.search(
            base,
            {
              scope: searchOptions.scope,
              filter: searchOptions.filter,
              attributes: searchOptions.attributes,
              sizeLimit: searchOptions.sizeLimit
            },
            (err, res) => {
              if (err) {
                reject(err);
                return;
              }
              res.on("searchEntry", (entry: SearchEntry) => {
                entries.push(parseSearchEntry(entry));
              });
              res.on("error", (searchErr: Error & { code?: number }) => {
                if (
                  searchOptions.sizeLimit &&
                  (searchErr.name === "SizeLimitExceededError" || searchErr.code === 4)
                ) {
                  resolve(entries);
                  return;
                }
                reject(searchErr);
              });
              res.on("end", () => {
                resolve(entries);
              });
            }
          );
        }),
      close: () =>
        new Promise<void>((resolve) => {
          try {
            client.unbind(() => {
              try {
                client.destroy();
              } catch {
                // ignore
              }
              resolve();
            });
          } catch {
            try {
              client.destroy();
            } catch {
              // ignore
            }
            resolve();
          }
        })
    };
  }
});
