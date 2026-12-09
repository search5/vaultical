import { useState } from "react";

import { Alert, AlertDescription, AlertTitle, Badge, Button, Input } from "@app/components/v3";
import { useCePamSessionSchema, useExecuteCePamSql } from "@app/hooks/api/pamCe";

type Props = {
  sessionId: string;
  initialSql?: string;
};

export const CePamDataExplorer = ({
  sessionId,
  initialSql = "SELECT current_user, current_database();"
}: Props) => {
  const { data: schemaItems = [], isLoading: loadingSchema } = useCePamSessionSchema(sessionId);
  const executeSql = useExecuteCePamSql();

  const [filter, setFilter] = useState("");
  const [sql, setSql] = useState(initialSql);
  const [result, setResult] = useState<{
    columns: string[];
    rows: Record<string, unknown>[];
    rowCount: number;
    durationMs: number;
  } | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const filteredItems = schemaItems.filter((item) =>
    `${item.schema}.${item.name}`.toLowerCase().includes(filter.trim().toLowerCase())
  );

  const runQuery = async (queryText: string) => {
    setErrorMsg(null);
    try {
      const res = await executeSql.mutateAsync({ sessionId, sql: queryText });
      setResult(res);
    } catch (err) {
      const msg = (err as { response?: { data?: { message?: string } } })?.response?.data?.message;
      setErrorMsg(msg || (err instanceof Error ? err.message : "Query execution failed."));
    }
  };

  return (
    <div
      className="grid grid-cols-1 gap-3 rounded-md border border-border p-3 md:grid-cols-4"
      data-testid="ce-pam-data-explorer"
    >
      <div className="flex flex-col gap-2 border-r border-border pr-2">
        <div className="flex items-center justify-between">
          <span className="text-xs font-semibold">Schema Explorer</span>
          <Badge variant="neutral">{schemaItems.length}</Badge>
        </div>
        <Input
          placeholder="Filter tables..."
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          data-testid="ce-pam-schema-filter"
        />
        <div
          className="flex max-h-64 flex-col gap-1 overflow-y-auto text-xs"
          data-testid="ce-pam-schema-tree"
        >
          {loadingSchema && <span className="text-muted">Loading schema...</span>}
          {!loadingSchema && filteredItems.length === 0 && (
            <span className="text-muted">No tables/collections discovered.</span>
          )}
          {filteredItems.map((item) => (
            <button
              key={`${item.schema}.${item.name}`}
              type="button"
              className="flex items-center justify-between rounded px-2 py-1 text-left font-mono hover:bg-mineshaft-700"
              data-testid={`ce-pam-schema-item-${item.name}`}
              onClick={async () => {
                setSql(item.sampleQuery);
                await runQuery(item.sampleQuery);
              }}
            >
              <span className="truncate">
                {item.schema}.{item.name}
              </span>
              <Badge variant="neutral">{item.kind}</Badge>
            </button>
          ))}
        </div>
      </div>

      <div className="flex flex-col gap-2 md:col-span-3">
        <textarea
          aria-label="Data Explorer SQL"
          rows={3}
          className="w-full rounded-md border border-border bg-transparent p-2 font-mono text-xs"
          value={sql}
          onChange={(e) => setSql(e.target.value)}
          data-testid="ce-pam-explorer-sql-input"
        />
        <div className="flex items-center gap-2">
          <Button
            type="button"
            size="sm"
            variant="project"
            isPending={executeSql.isPending}
            onClick={async () => {
              await runQuery(sql);
            }}
            data-testid="ce-pam-explorer-run-btn"
          >
            Run Query
          </Button>
          {result && (
            <span className="text-xs text-muted">
              {result.rowCount} rows ({result.durationMs}ms)
            </span>
          )}
        </div>

        {errorMsg && (
          <Alert variant="danger" data-testid="ce-pam-explorer-error">
            <AlertTitle>Execution Blocked / Failed</AlertTitle>
            <AlertDescription>{errorMsg}</AlertDescription>
          </Alert>
        )}

        {result && result.columns.length > 0 && (
          <div
            className="max-h-64 overflow-auto rounded border border-border"
            data-testid="ce-pam-explorer-table"
          >
            <table className="w-full border-collapse text-left font-mono text-xs">
              <thead className="border-b border-border bg-mineshaft-800">
                <tr>
                  {result.columns.map((col) => (
                    <th key={col} className="px-2 py-1 font-semibold">
                      {col}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {result.rows.map((row) => (
                  <tr
                    key={JSON.stringify(row)}
                    className="border-b border-border/50"
                  >
                    {result.columns.map((col) => (
                      <td key={col} className="max-w-xs truncate px-2 py-1">
                        {typeof row[col] === "object" && row[col] !== null
                          ? JSON.stringify(row[col])
                          : String(row[col] ?? "")}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
