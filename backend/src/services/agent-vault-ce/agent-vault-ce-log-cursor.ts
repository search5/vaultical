import { BadRequestError } from "@app/lib/errors";

export type TLogCursor = { createdAt: Date; id: string };

export const encodeLogCursor = ({ createdAt, id }: TLogCursor) =>
  Buffer.from(JSON.stringify({ t: createdAt.toISOString(), i: id })).toString("base64url");

export const decodeLogCursor = (cursor: string): TLogCursor => {
  const invalid = () => new BadRequestError({ message: "The cursor is not valid. Start again without a cursor." });
  try {
    const parsed = JSON.parse(Buffer.from(cursor, "base64url").toString("utf8")) as { t?: unknown; i?: unknown };
    if (typeof parsed.t !== "string" || typeof parsed.i !== "string") throw invalid();
    const createdAt = new Date(parsed.t);
    if (Number.isNaN(createdAt.getTime())) throw invalid();
    return { createdAt, id: parsed.i };
  } catch {
    throw invalid();
  }
};

// `rows` is newest first and holds up to limit + 1 rows; the extra one only tells whether another page exists.
export const paginateLogRows = <T extends TLogCursor>(rows: T[], limit: number) => {
  if (rows.length <= limit) return { items: rows, nextCursor: null as string | null };
  const items = rows.slice(0, limit);
  return { items, nextCursor: encodeLogCursor(items[items.length - 1]) as string | null };
};

export const parseLogTarget = (
  target: string
): { host: string | null; port: number | null; path: string | null } => {
  try {
    const url = new URL(target);
    const defaultPort = url.protocol === "https:" ? 443 : 80;
    return { host: url.hostname, port: url.port ? Number(url.port) : defaultPort, path: url.pathname };
  } catch {
    return { host: null, port: null, path: null };
  }
};
