import { useEffect, useRef, useState } from "react";

import { Badge, Button } from "@app/components/v3";
import initRdpDecoder, { RdpDecoder } from "@app/lib/ironrdp-decoder/infisical_rdp_decoder";

type Props = {
  sessionId: string;
  ticket: string;
  onDisconnect?: () => void;
};

// TPKT + X.224 Connection Request (RDP Negotiation Request: Standard RDP / TLS)
const buildRdpX224ConnectionRequest = () =>
  new Uint8Array([
    0x03, 0x00, 0x00, 0x13, // TPKT v3, length 19
    0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 CR TPDU
    0x01, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00 // RDP_NEG_REQ (PROTOCOL_RDP)
  ]);

export const CePamRdpViewer = ({ sessionId, ticket, onDisconnect }: Props) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const decoderRef = useRef<RdpDecoder | null>(null);
  const wasmMemoryRef = useRef<WebAssembly.Memory | null>(null);
  const [wasmReady, setWasmReady] = useState(false);
  const [status, setStatus] = useState<"connecting" | "handshake_ok" | "closed" | "error">(
    "connecting"
  );
  const [protocolLog, setProtocolLog] = useState<Array<{ id: string; text: string }>>([]);
  const [bytesReceived, setBytesReceived] = useState(0);

  useEffect(() => {
    let seq = 0;
    const appendLog = (line: string) => {
      seq += 1;
      setProtocolLog((prev) => [...prev.slice(-14), { id: `${sessionId}-${seq}`, text: line }]);
    };

    const drawCanvas = (headline: string, detail: string, ok: boolean) => {
      const canvas = canvasRef.current;
      if (!canvas) return;
      const ctx = canvas.getContext("2d");
      if (!ctx) return;
      ctx.fillStyle = "#0b1220";
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.strokeStyle = ok ? "#22c55e" : "#38bdf8";
      ctx.lineWidth = 2;
      ctx.strokeRect(12, 12, canvas.width - 24, canvas.height - 24);
      ctx.fillStyle = "#e2e8f0";
      ctx.font = "bold 18px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillText("Infisical CE PAM — Web RDP Gateway (TPKT / X.224)", 32, 54);
      ctx.fillStyle = ok ? "#4ade80" : "#93c5fd";
      ctx.font = "14px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillText(headline, 32, 92);
      ctx.fillStyle = "#94a3b8";
      ctx.font = "12px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillText(detail, 32, 122);
      ctx.fillText(`Session: ${sessionId}`, 32, 148);
    };

    drawCanvas("Connecting to WebSocket RDP gateway...", "Initializing IronRDP WASM decoder + X.224", false);

    let wasmDisposed = false;
    initRdpDecoder()
      .then((wasmOut) => {
        if (wasmDisposed) return;
        wasmMemoryRef.current = wasmOut.memory;
        decoderRef.current = new RdpDecoder(820, 220);
        setWasmReady(true);
        appendLog("IronRDP WASM decoder initialized (820x220 RGBA32 framebuffer)");
      })
      .catch(() => {
        // fallback to canvas status renderer
      });

    const wsProtocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${wsProtocol}//${window.location.host}/api/v1/ce/pam/ws/rdp/${sessionId}?ticket=${encodeURIComponent(ticket)}`;

    let ws: WebSocket | null = null;
    let disposed = false;

    const timer = window.setTimeout(() => {
      if (disposed) return;
      ws = new WebSocket(wsUrl);
      ws.binaryType = "arraybuffer";
      wsRef.current = ws;

      ws.onopen = () => {
        appendLog("WebSocket RDP gateway opened; sending X.224 Connection Request (19 bytes)");
        window.setTimeout(() => {
          if (ws && ws.readyState === WebSocket.OPEN) {
            ws.send(buildRdpX224ConnectionRequest());
          }
        }, 250);
      };

      ws.onmessage = (event) => {
        if (event.data instanceof ArrayBuffer) {
          const bytes = new Uint8Array(event.data);
          setBytesReceived((prev) => prev + bytes.byteLength);
          const hexPreview = Array.from(bytes.slice(0, 12))
            .map((b) => b.toString(16).padStart(2, "0"))
            .join(" ");
          const isTpktX224Confirm = bytes.length >= 6 && bytes[0] === 0x03 && bytes[5] === 0xd0;
          if (isTpktX224Confirm) {
            setStatus("handshake_ok");
            appendLog(
              `Received RDP X.224 Connection Confirm (${bytes.byteLength} bytes): ${hexPreview}`
            );
            drawCanvas(
              "RDP X.224 Connection Confirm (0x03 0x00 ... 0xD0) Verified",
              `Live XRDP server responded (${bytes.byteLength} bytes) — gateway channel active`,
              true
            );
          } else {
            appendLog(`Received binary frame (${bytes.byteLength} bytes): ${hexPreview}`);
            const dec = decoderRef.current;
            const mem = wasmMemoryRef.current;
            const canvas = canvasRef.current;
            if (dec && mem && canvas) {
              try {
                const dirtyCount = dec.feed(0, bytes);
                if (dirtyCount > 0) {
                  const ctx = canvas.getContext("2d");
                  const fb = new Uint8ClampedArray(mem.buffer, dec.buffer_ptr(), dec.buffer_len());
                  ctx?.putImageData(new ImageData(fb, dec.width(), dec.height()), 0, 0);
                }
              } catch {
                // ignore non-graphics control PDU
              }
            }
          }
        } else if (typeof event.data === "string") {
          appendLog(`Gateway message: ${event.data}`);
          if (event.data.includes('"type":"error"')) {
            setStatus("error");
            drawCanvas("RDP Gateway Error", event.data, false);
          }
        }
      };

      ws.onerror = () => {
        setStatus("error");
        appendLog("WebSocket RDP gateway error");
      };

      ws.onclose = () => {
        setStatus((prev) => (prev === "handshake_ok" ? "handshake_ok" : "closed"));
        appendLog("WebSocket RDP gateway closed");
      };
    }, 0);

    return () => {
      disposed = true;
      wasmDisposed = true;
      window.clearTimeout(timer);
      ws?.close();
      decoderRef.current?.free();
      decoderRef.current = null;
    };
  }, [sessionId, ticket]);

  const getStatusVariant = () => {
    if (status === "handshake_ok") return "success";
    if (status === "error") return "danger";
    return "neutral";
  };

  return (
    <div
      className="flex flex-col gap-2 rounded-md border border-border bg-mineshaft-900 p-3"
      data-testid="ce-pam-rdp-viewer"
    >
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="text-xs font-medium">
            Web RDP Gateway Viewer ({sessionId.slice(0, 8)})
          </span>
          <Badge variant={getStatusVariant()} data-testid="ce-pam-rdp-status">
            {status}
          </Badge>
          {wasmReady && (
            <Badge variant="success" data-testid="ce-pam-rdp-wasm-badge">
              IronRDP WASM
            </Badge>
          )}
          <span className="font-mono text-xs text-muted">{bytesReceived} B rx</span>
        </div>
        <Button
          type="button"
          size="xs"
          variant="danger"
          data-testid="ce-pam-rdp-disconnect-btn"
          onClick={() => {
            wsRef.current?.close();
            onDisconnect?.();
          }}
        >
          Disconnect
        </Button>
      </div>

      <canvas
        ref={canvasRef}
        width={820}
        height={220}
        className="w-full rounded border border-border bg-[#0b1220]"
        data-testid="ce-pam-rdp-canvas"
      />

      <div
        className="rounded border border-border bg-mineshaft-800 p-2 font-mono text-xs"
        data-testid="ce-pam-rdp-log"
      >
        {protocolLog.map((entry) => (
          <div key={entry.id}>{entry.text}</div>
        ))}
      </div>
    </div>
  );
};
