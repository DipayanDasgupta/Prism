// client/src/components/ScanForm.jsx
import { useState } from "react";

const MODULES = ["xss", "sqli"];

export default function ScanForm({ apiBase, onScanStarted }) {
  const [targetUrl, setTargetUrl]   = useState("http://localhost:3000");
  const [modules,   setModules]     = useState(["xss", "sqli"]);
  const [loading,   setLoading]     = useState(false);
  const [error,     setError]       = useState("");

  function toggleModule(mod) {
    setModules((prev) =>
      prev.includes(mod) ? prev.filter((m) => m !== mod) : [...prev, mod]
    );
  }

  async function handleStart() {
    if (!targetUrl.trim()) return setError("Enter a target URL");
    if (modules.length === 0) return setError("Select at least one module");
    setError("");
    setLoading(true);
    try {
      const resp = await fetch(`${apiBase}/api/scan/start`, {
        method:  "POST",
        headers: { "Content-Type": "application/json" },
        body:    JSON.stringify({ targetUrl, modules }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Server error");
      onScanStarted(data.scanId);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="rounded-lg border border-gray-700 bg-gray-900 p-4 space-y-4">
      <h2 className="text-xs uppercase tracking-widest text-red-500 font-bold">New Scan</h2>

      <div>
        <label className="block text-xs text-gray-400 mb-1">Target URL</label>
        <input
          className="w-full bg-gray-800 border border-gray-600 rounded px-3 py-2 text-sm text-gray-100 focus:outline-none focus:border-red-500"
          value={targetUrl}
          onChange={(e) => setTargetUrl(e.target.value)}
          placeholder="http://localhost:3000"
        />
      </div>

      <div>
        <label className="block text-xs text-gray-400 mb-2">Scan Modules</label>
        <div className="flex gap-2">
          {MODULES.map((mod) => (
            <button
              key={mod}
              onClick={() => toggleModule(mod)}
              className={`px-3 py-1 rounded text-xs uppercase font-bold border transition-colors ${
                modules.includes(mod)
                  ? "bg-red-700 border-red-500 text-white"
                  : "border-gray-600 text-gray-400 hover:border-gray-400"
              }`}
            >
              {mod}
            </button>
          ))}
        </div>
      </div>

      {error && <p className="text-xs text-red-400">{error}</p>}

      <button
        onClick={handleStart}
        disabled={loading}
        className="w-full py-2 rounded bg-red-700 hover:bg-red-600 text-white text-sm font-bold uppercase tracking-widest disabled:opacity-50 transition-colors"
      >
        {loading ? "Launching..." : "▶ Launch Scan"}
      </button>
    </div>
  );
}
