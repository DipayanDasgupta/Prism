// client/src/App.jsx
import { useState, useEffect, useRef } from "react";
import { io } from "socket.io-client";
import ScanForm from "./components/ScanForm";
import ScanHistory from "./components/ScanHistory";
import FindingsPanel from "./components/FindingsPanel";
import LogStream from "./components/LogStream";

const API = import.meta.env.VITE_API_URL || "http://localhost:4000";

export default function App() {
  const [activeScanId, setActiveScanId]   = useState(null);
  const [scanData,     setScanData]       = useState(null);
  const [logs,         setLogs]           = useState([]);
  const [scanStatus,   setScanStatus]     = useState(null);
  const [historyKey,   setHistoryKey]     = useState(0); // bump to refresh history
  const socketRef = useRef(null);

  // ── Socket.io — subscribe to live scan events ─────────────────────────────
  useEffect(() => {
    if (!activeScanId) return;

    setLogs([]);
    setScanData(null);
    setScanStatus("running");

    const socket = io(API);
    socketRef.current = socket;

    socket.on(`scan:${activeScanId}:log`, ({ msg }) =>
      setLogs((prev) => [...prev, msg])
    );

    socket.on(`scan:${activeScanId}:status`, async ({ status, riskRating, findingCount }) => {
      setScanStatus(status);
      if (status === "completed" || status === "error") {
        socket.disconnect();
        setHistoryKey((k) => k + 1);
        // Fetch full results
        const resp = await fetch(`${API}/api/scan/${activeScanId}`);
        const data = await resp.json();
        setScanData(data);
      }
    });

    return () => socket.disconnect();
  }, [activeScanId]);

  // ── Load a past scan from history ─────────────────────────────────────────
  async function loadScan(id) {
    setActiveScanId(id);
    setScanStatus(null);
    setLogs([]);
    const resp = await fetch(`${API}/api/scan/${id}`);
    const data = await resp.json();
    setScanData(data);
    setScanStatus(data.scan.status);
  }

  return (
    <div className="min-h-screen bg-gray-950 text-gray-100 font-mono">
      {/* ── Header ─────────────────────────────────────────────────────────── */}
      <header className="border-b border-red-700/40 bg-gray-900 px-6 py-4 flex items-center gap-4">
        <span className="text-2xl font-bold tracking-widest text-red-500">▲ PRISM</span>
        <span className="text-xs text-gray-400 uppercase tracking-widest">
          Proactive Reconnaissance &amp; Injection Scanning Module
        </span>
        <span className="ml-auto text-xs text-gray-600">
          Target: OWASP Juice Shop · Modules: XSS · SQLi
        </span>
      </header>

      <main className="max-w-7xl mx-auto px-4 py-6 grid grid-cols-12 gap-6">
        {/* Left column */}
        <aside className="col-span-3 space-y-6">
          <ScanForm
            apiBase={API}
            onScanStarted={(id) => setActiveScanId(id)}
          />
          <ScanHistory
            apiBase={API}
            refreshKey={historyKey}
            onSelectScan={loadScan}
            activeScanId={activeScanId}
          />
        </aside>

        {/* Main panel */}
        <section className="col-span-9 space-y-6">
          {/* Live log */}
          <LogStream logs={logs} status={scanStatus} scanId={activeScanId} />

          {/* Risk badge */}
          {scanData?.scan?.riskRating && (
            <div className={`rounded-lg border px-5 py-4 ${riskColors[scanData.scan.riskRating]}`}>
              <p className="text-xs uppercase tracking-widest mb-1">Overall Risk Rating</p>
              <p className="text-3xl font-bold">{scanData.scan.riskRating}</p>
              <p className="text-sm mt-2 text-gray-300">{scanData.scan.executiveSummary}</p>
            </div>
          )}

          {/* Findings */}
          {scanData?.findings?.length > 0 && (
            <FindingsPanel findings={scanData.findings} />
          )}

          {scanData?.findings?.length === 0 && scanStatus === "completed" && (
            <div className="rounded border border-green-700/40 bg-green-900/20 p-6 text-green-400 text-sm">
              ✓ No confirmed vulnerabilities found in this scan.
            </div>
          )}
        </section>
      </main>
    </div>
  );
}

const riskColors = {
  Critical: "border-red-600/60 bg-red-900/20 text-red-300",
  High:     "border-orange-600/60 bg-orange-900/20 text-orange-300",
  Medium:   "border-yellow-600/60 bg-yellow-900/20 text-yellow-300",
  Low:      "border-blue-600/60 bg-blue-900/20 text-blue-300",
  None:     "border-green-600/60 bg-green-900/20 text-green-300",
};
