// client/src/components/ScanHistory.jsx
import { useEffect, useState } from "react";

const STATUS_COLORS = {
  completed: "text-green-400",
  running:   "text-yellow-400 animate-pulse",
  error:     "text-red-400",
  queued:    "text-gray-400",
};

const RISK_BADGES = {
  Critical: "bg-red-900/60 text-red-300",
  High:     "bg-orange-900/60 text-orange-300",
  Medium:   "bg-yellow-900/60 text-yellow-300",
  Low:      "bg-blue-900/60 text-blue-300",
};

export default function ScanHistory({ apiBase, refreshKey, onSelectScan, activeScanId }) {
  const [scans, setScans] = useState([]);

  useEffect(() => {
    fetch(`${apiBase}/api/scan/`)
      .then((r) => r.json())
      .then(setScans)
      .catch(() => {});
  }, [refreshKey, apiBase]);

  if (scans.length === 0)
    return (
      <div className="rounded-lg border border-gray-700 bg-gray-900 p-4">
        <h2 className="text-xs uppercase tracking-widest text-gray-500 font-bold mb-3">Scan History</h2>
        <p className="text-xs text-gray-600">No scans yet.</p>
      </div>
    );

  return (
    <div className="rounded-lg border border-gray-700 bg-gray-900 p-4">
      <h2 className="text-xs uppercase tracking-widest text-red-500 font-bold mb-3">Scan History</h2>
      <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
        {scans.map((s) => (
          <button
            key={s._id}
            onClick={() => onSelectScan(s._id)}
            className={`w-full text-left rounded border p-2 text-xs transition-colors ${
              activeScanId === s._id
                ? "border-red-600 bg-gray-800"
                : "border-gray-700 hover:border-gray-500"
            }`}
          >
            <div className="flex justify-between items-center mb-1">
              <span className={`font-bold uppercase ${STATUS_COLORS[s.status] || "text-gray-400"}`}>
                {s.status}
              </span>
              {s.riskRating && (
                <span className={`px-2 py-0.5 rounded text-xs font-bold ${RISK_BADGES[s.riskRating] || ""}`}>
                  {s.riskRating}
                </span>
              )}
            </div>
            <div className="text-gray-400 truncate">{s.targetUrl}</div>
            <div className="text-gray-600 mt-0.5">
              {s.findingCount ?? 0} finding(s) · {new Date(s.createdAt).toLocaleTimeString()}
            </div>
          </button>
        ))}
      </div>
    </div>
  );
}
