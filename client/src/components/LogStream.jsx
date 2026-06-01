// client/src/components/LogStream.jsx
import { useEffect, useRef } from "react";

export default function LogStream({ logs, status, scanId }) {
  const bottomRef = useRef(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [logs]);

  if (!scanId) return null;

  return (
    <div className="rounded-lg border border-gray-700 bg-gray-950">
      <div className="flex items-center gap-3 px-4 py-2 border-b border-gray-700">
        <span
          className={`w-2 h-2 rounded-full ${
            status === "running"   ? "bg-yellow-400 animate-pulse" :
            status === "completed" ? "bg-green-400" :
            status === "error"     ? "bg-red-500" : "bg-gray-500"
          }`}
        />
        <span className="text-xs uppercase tracking-widest text-gray-400">
          Scan Log — {scanId}
        </span>
        <span className="ml-auto text-xs text-gray-600 uppercase">{status}</span>
      </div>
      <div className="h-48 overflow-y-auto p-4 space-y-1 text-xs text-gray-300">
        {logs.length === 0 ? (
          <span className="text-gray-600">Waiting for scan output...</span>
        ) : (
          logs.map((line, i) => (
            <div
              key={i}
              className={
                line.includes("⚠") || line.includes("FINDING")
                  ? "text-red-400 font-bold"
                  : line.includes("✓") || line.includes("🏁")
                  ? "text-green-400"
                  : line.includes("▶")
                  ? "text-yellow-300"
                  : "text-gray-400"
              }
            >
              <span className="text-gray-600 mr-2">{String(i + 1).padStart(3, "0")}</span>
              {line}
            </div>
          ))
        )}
        <div ref={bottomRef} />
      </div>
    </div>
  );
}
