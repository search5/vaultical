import { useEffect, useRef, useState } from "react";
import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";

import { Badge, Button, Input } from "@app/components/v3";

import "@xterm/xterm/css/xterm.css";

type Props = {
  sessionId: string;
  ticket: string;
  protocol: "ssh" | "rdp";
  onDisconnect?: () => void;
};

export const CePamWebTerminal = ({ sessionId, ticket, protocol, onDisconnect }: Props) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const [status, setStatus] = useState<"connecting" | "connected" | "closed" | "error">(
    "connecting"
  );
  const [lastOutput, setLastOutput] = useState("");
  const [quickCmd, setQuickCmd] = useState("");

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return undefined;

    const term = new Terminal({
      cursorBlink: true,
      fontSize: 13,
      fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
      theme: {
        background: "#0d1117",
        foreground: "#e6edf3",
        cursor: "#58a6ff"
      }
    });
    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    term.open(container);
    fitAddon.fit();
    termRef.current = term;

    const wsProtocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${wsProtocol}//${window.location.host}/api/v1/ce/pam/ws/${protocol}/${sessionId}?ticket=${encodeURIComponent(ticket)}`;

    term.writeln(
      `\x1b[36m[CE PAM] Connecting to ${protocol.toUpperCase()} session ${sessionId.slice(0, 8)}...\x1b[0m`
    );

    let ws: WebSocket | null = null;
    let disposed = false;

    const connectTimer = window.setTimeout(() => {
      if (disposed) return;
      ws = new WebSocket(wsUrl);
      wsRef.current = ws;

      ws.onopen = () => {
        setStatus("connected");
        ws?.send(JSON.stringify({ type: "resize", cols: term.cols, rows: term.rows }));
        term.focus();
      };

      ws.onmessage = (event) => {
        const payload = typeof event.data === "string" ? event.data : "";
        if (payload.startsWith("{") && payload.includes('"type":"error"')) {
          try {
            const parsed = JSON.parse(payload) as { message?: string };
            const errLine = `[PAM Error] ${parsed.message ?? payload}`;
            term.writeln(`\r\n\x1b[31m${errLine}\x1b[0m`);
            setLastOutput((prev) => (prev + "\n" + errLine).slice(-4000));
            setStatus("error");
            return;
          } catch {
            // render raw text
          }
        }
        term.write(payload);
        setLastOutput((prev) => (prev + payload).slice(-4000));
      };

      ws.onerror = () => {
        setStatus("error");
        term.writeln("\r\n\x1b[31m[CE PAM] WebSocket connection error.\x1b[0m");
      };

      ws.onclose = () => {
        setStatus("closed");
        term.writeln("\r\n\x1b[33m[CE PAM] Session closed. Recording saved.\x1b[0m");
      };
    }, 0);

    const dataSub = term.onData((data) => {
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(data);
      }
    });

    const resizeSub = term.onResize(({ cols, rows }) => {
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: "resize", cols, rows }));
      }
    });

    const handleWindowResize = () => {
      fitAddon.fit();
    };
    window.addEventListener("resize", handleWindowResize);

    return () => {
      disposed = true;
      window.clearTimeout(connectTimer);
      window.removeEventListener("resize", handleWindowResize);
      dataSub.dispose();
      resizeSub.dispose();
      ws?.close();
      term.dispose();
    };
  }, [sessionId, ticket, protocol]);

  const handleSendCommand = () => {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN || !quickCmd.trim()) return;
    ws.send(`${quickCmd}\n`);
    setQuickCmd("");
    termRef.current?.focus();
  };

  const handleDisconnect = () => {
    wsRef.current?.close();
    onDisconnect?.();
  };

  const getStatusVariant = () => {
    if (status === "connected") return "success";
    if (status === "error") return "danger";
    return "neutral";
  };

  return (
    <div
      className="flex flex-col gap-2 rounded-md border border-border bg-mineshaft-900 p-3"
      data-testid="ce-pam-web-terminal"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="text-xs font-medium">
            Interactive Web {protocol.toUpperCase()} Terminal ({sessionId.slice(0, 8)})
          </span>
          <Badge variant={getStatusVariant()} data-testid="ce-pam-terminal-status">
            {status}
          </Badge>
        </div>
        <div className="flex items-center gap-2">
          <Input
            placeholder="Run command (or type directly in terminal)..."
            value={quickCmd}
            onChange={(e) => setQuickCmd(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") handleSendCommand();
            }}
            className="w-64"
            data-testid="ce-pam-terminal-cmd-input"
          />
          <Button
            type="button"
            size="xs"
            variant="project"
            isDisabled={status !== "connected" || !quickCmd.trim()}
            onClick={handleSendCommand}
            data-testid="ce-pam-terminal-send-btn"
          >
            Send
          </Button>
          <Button
            type="button"
            size="xs"
            variant="danger"
            onClick={handleDisconnect}
            data-testid="ce-pam-terminal-disconnect-btn"
          >
            Disconnect
          </Button>
        </div>
      </div>

      <div
        ref={containerRef}
        className="h-72 w-full overflow-hidden rounded border border-border bg-[#0d1117] p-1"
        data-testid="ce-pam-xterm-canvas"
      />
      <pre className="sr-only" data-testid="ce-pam-terminal-transcript">
        {lastOutput}
      </pre>
    </div>
  );
};
