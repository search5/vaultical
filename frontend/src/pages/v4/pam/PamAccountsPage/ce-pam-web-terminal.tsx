import { useEffect, useRef, useState } from "react";
import { Badge } from "@infisical/cipher/ui/badge";
import { Button } from "@infisical/cipher/ui/button";
import { Input } from "@infisical/cipher/ui/input";
import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";

import "@xterm/xterm/css/xterm.css";

type Props = {
  sessionId: string;
  ticket: string;
  protocol: "ssh" | "rdp";
  onDisconnect?: () => void;
};

export const CePamWebTerminalV4 = ({ sessionId, ticket, protocol, onDisconnect }: Props) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const [status, setStatus] = useState<"connecting" | "connected" | "closed" | "error">(
    "connecting"
  );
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
        term.write(payload);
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
      if (ws && ws.readyState === WebSocket.OPEN) ws.send(data);
    });
    const resizeSub = term.onResize(({ cols, rows }) => {
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: "resize", cols, rows }));
      }
    });
    const onResize = () => fitAddon.fit();
    window.addEventListener("resize", onResize);

    return () => {
      disposed = true;
      window.clearTimeout(connectTimer);
      window.removeEventListener("resize", onResize);
      dataSub.dispose();
      resizeSub.dispose();
      ws?.close();
      term.dispose();
    };
  }, [sessionId, ticket, protocol]);

  const sendCommand = () => {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN || !quickCmd.trim()) return;
    ws.send(`${quickCmd}\n`);
    setQuickCmd("");
    termRef.current?.focus();
  };

  const getTone = () => {
    if (status === "connected") return "ok";
    if (status === "error") return "bad";
    return "outline";
  };

  return (
    <div
      style={{ display: "flex", flexDirection: "column", gap: 8 }}
      data-testid="ce-pam-web-terminal"
    >
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <span>
            Interactive Web {protocol.toUpperCase()} Terminal ({sessionId.slice(0, 8)})
          </span>
          <Badge tone={getTone()}>{status}</Badge>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <Input
            placeholder="Run command..."
            value={quickCmd}
            onChange={(e) => setQuickCmd(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") sendCommand();
            }}
          />
          <Button
            type="button"
            size="sm"
            variant="accent"
            disabled={status !== "connected" || !quickCmd.trim()}
            onClick={sendCommand}
          >
            Send
          </Button>
          <Button
            type="button"
            size="sm"
            variant="destructive"
            onClick={() => {
              wsRef.current?.close();
              onDisconnect?.();
            }}
          >
            Disconnect
          </Button>
        </div>
      </div>
      <div
        ref={containerRef}
        style={{ height: 280, width: "100%", background: "#0d1117", borderRadius: 6, padding: 4 }}
      />
    </div>
  );
};
