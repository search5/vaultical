import { useEffect, useMemo, useRef, useState } from "react";
import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";

import { Badge, Button, Input } from "@app/components/v3";

import "@xterm/xterm/css/xterm.css";

type CastEvent = {
  timeSec: number;
  stream: string;
  data: string;
};

const parseAsciicastV2 = (raw: string): CastEvent[] => {
  const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
  const events: CastEvent[] = [];
  for (let i = 1; i < lines.length; i += 1) {
    try {
      const parsed = JSON.parse(lines[i]) as [number, string, string];
      if (Array.isArray(parsed) && typeof parsed[0] === "number" && typeof parsed[2] === "string") {
        events.push({ timeSec: parsed[0], stream: parsed[1] || "o", data: parsed[2] });
      }
    } catch {
      // skip malformed line
    }
  }
  return events;
};

type Props = {
  content: string;
};

export const CePamAsciicastPlayer = ({ content }: Props) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const events = useMemo(() => parseAsciicastV2(content), [content]);
  const totalDuration = events.length > 0 ? events[events.length - 1].timeSec : 0;

  const [currentIndex, setCurrentIndex] = useState(events.length);
  const [isPlaying, setIsPlaying] = useState(false);
  const [speed, setSpeed] = useState<1 | 2 | 4>(1);
  const [searchQuery, setSearchQuery] = useState("");

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return undefined;
    const term = new Terminal({
      disableStdin: true,
      fontSize: 12,
      fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
      theme: { background: "#0d1117", foreground: "#e6edf3" }
    });
    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    term.open(container);
    fitAddon.fit();
    termRef.current = term;

    return () => {
      term.dispose();
      termRef.current = null;
    };
  }, []);

  useEffect(() => {
    const term = termRef.current;
    if (!term) return;
    term.reset();
    for (let i = 0; i < Math.min(currentIndex, events.length); i += 1) {
      if (events[i].stream === "o") {
        term.write(events[i].data);
      }
    }
  }, [currentIndex, events]);

  useEffect(() => {
    if (!isPlaying) return undefined;
    if (currentIndex >= events.length) {
      setIsPlaying(false);
      return undefined;
    }
    const prevTime = currentIndex > 0 ? events[currentIndex - 1].timeSec : 0;
    const nextTime = events[currentIndex].timeSec;
    const delayMs = Math.max(40, Math.min(1200, ((nextTime - prevTime) * 1000) / speed));
    const timer = window.setTimeout(() => {
      setCurrentIndex((idx) => idx + 1);
    }, delayMs);
    return () => window.clearTimeout(timer);
  }, [isPlaying, currentIndex, events, speed]);

  const matchedEvents = searchQuery.trim()
    ? events.filter((e) => e.data.toLowerCase().includes(searchQuery.trim().toLowerCase()))
    : [];

  return (
    <div
      className="flex flex-col gap-2 rounded-md border border-border bg-mineshaft-900 p-3"
      data-testid="ce-pam-asciicast-player"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="text-xs font-semibold">Asciicast v2 Timeline Player</span>
          <Badge variant="neutral">
            {currentIndex}/{events.length} frames ({totalDuration.toFixed(1)}s)
          </Badge>
        </div>
        <div className="flex items-center gap-1.5">
          <Button
            type="button"
            size="xs"
            variant="project"
            data-testid="ce-pam-player-toggle-btn"
            onClick={() => {
              if (currentIndex >= events.length) setCurrentIndex(0);
              setIsPlaying((p) => !p);
            }}
          >
            {isPlaying ? "Pause" : "Play"}
          </Button>
          <Button
            type="button"
            size="xs"
            variant="outline"
            onClick={() => {
              setIsPlaying(false);
              setCurrentIndex(0);
            }}
          >
            Restart
          </Button>
          {([1, 2, 4] as const).map((s) => (
            <Button
              key={s}
              type="button"
              size="xs"
              variant={speed === s ? "project" : "outline"}
              onClick={() => setSpeed(s)}
            >
              {s}x
            </Button>
          ))}
          <Input
            placeholder="Search transcript..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-40"
            data-testid="ce-pam-player-search"
          />
        </div>
      </div>

      <input
        type="range"
        min={0}
        max={events.length}
        value={currentIndex}
        aria-label="Recording Timeline"
        onChange={(e) => {
          setIsPlaying(false);
          setCurrentIndex(Number(e.target.value));
        }}
        className="w-full"
        data-testid="ce-pam-player-scrubber"
      />

      {searchQuery.trim() && (
        <div className="text-xs text-muted">
          Matched {matchedEvents.length} frame(s) for &ldquo;{searchQuery}&rdquo;
        </div>
      )}

      <div
        ref={containerRef}
        className="h-52 w-full overflow-hidden rounded border border-border bg-[#0d1117] p-1"
      />
      <pre className="sr-only" data-testid="ce-pam-recording-viewer">
        {content}
      </pre>
    </div>
  );
};
