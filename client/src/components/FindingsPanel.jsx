// client/src/components/FindingsPanel.jsx
import { useState } from "react";

const SEV_COLORS = {
  Critical: { border: "border-red-600",    bg: "bg-red-950",    text: "text-red-300",    badge: "bg-red-700" },
  High:     { border: "border-orange-600", bg: "bg-orange-950", text: "text-orange-300", badge: "bg-orange-700" },
  Medium:   { border: "border-yellow-600", bg: "bg-yellow-950", text: "text-yellow-300", badge: "bg-yellow-700" },
  Low:      { border: "border-blue-600",   bg: "bg-blue-950",   text: "text-blue-300",   badge: "bg-blue-700" },
  Info:     { border: "border-gray-600",   bg: "bg-gray-900",   text: "text-gray-300",   badge: "bg-gray-700" },
};

export default function FindingsPanel({ findings }) {
  const [open, setOpen] = useState(null);

  const confirmed = findings.filter((f) => !f.falsePositive);
  const fps       = findings.filter((f) => f.falsePositive);

  return (
    <div className="space-y-3">
      <div className="flex items-center gap-4">
        <h2 className="text-xs uppercase tracking-widest text-red-500 font-bold">
          Findings ({confirmed.length} confirmed / {fps.length} false positive)
        </h2>
      </div>

      {confirmed.map((f) => (
        <FindingCard key={f._id} finding={f} open={open === f._id} onToggle={() => setOpen(open === f._id ? null : f._id)} />
      ))}

      {fps.length > 0 && (
        <details className="rounded border border-gray-700">
          <summary className="px-4 py-2 text-xs text-gray-500 cursor-pointer">
            {fps.length} false positive(s) — click to expand
          </summary>
          <div className="p-3 space-y-2">
            {fps.map((f) => (
              <FindingCard key={f._id} finding={f} open={false} onToggle={() => {}} dimmed />
            ))}
          </div>
        </details>
      )}
    </div>
  );
}

function FindingCard({ finding: f, open, onToggle, dimmed = false }) {
  const c = SEV_COLORS[f.severity] || SEV_COLORS.Info;

  return (
    <div
      className={`rounded-lg border ${c.border} ${c.bg} ${dimmed ? "opacity-50" : ""} transition-all`}
    >
      {/* Header row */}
      <button
        onClick={onToggle}
        className="w-full text-left px-4 py-3 flex items-start gap-3"
      >
        <span className={`mt-0.5 px-2 py-0.5 rounded text-xs font-bold uppercase ${c.badge} text-white shrink-0`}>
          {f.severity}
        </span>
        <div className="flex-1 min-w-0">
          <p className={`text-sm font-bold ${c.text}`}>
            [{f.type}] {f.subtype}
            {f.exploitabilityScore != null && (
              <span className="ml-2 text-xs font-normal text-gray-400">
                CVSS-E: {f.exploitabilityScore.toFixed(1)}
              </span>
            )}
          </p>
          <p className="text-xs text-gray-400 truncate mt-0.5">
            {f.url}  ·  param: <span className="text-gray-300">{f.parameter}</span>
          </p>
        </div>
        <span className="text-gray-500 text-sm shrink-0">{open ? "▲" : "▼"}</span>
      </button>

      {/* Expanded detail */}
      {open && (
        <div className="border-t border-gray-700/50 px-4 py-4 space-y-4 text-xs text-gray-300">

          {/* Evidence */}
          <Section title="Evidence">
            <p>{f.evidence}</p>
          </Section>

          {/* Attack narrative from Claude */}
          {f.attackNarrative && (
            <Section title="AI Attack Narrative">
              <p className="italic text-gray-400">{f.attackNarrative}</p>
            </Section>
          )}

          {/* OWASP classification */}
          {f.owasp && (
            <Section title="OWASP Classification">
              <span className="bg-gray-800 px-2 py-0.5 rounded">{f.owasp}</span>
            </Section>
          )}

          {/* Request/Response */}
          <div className="grid grid-cols-2 gap-3">
            <Section title="Request">
              <CodeBlock>
{`${f.request?.method} ${f.request?.url}
User-Agent: PRISM/1.0
`}
              </CodeBlock>
            </Section>
            <Section title="Response">
              <CodeBlock>
{`HTTP ${f.response?.status}  (${f.response?.latencyMs}ms)

${f.response?.bodySnippet || ""}`}
              </CodeBlock>
            </Section>
          </div>

          {/* Payload */}
          <Section title="Payload">
            <CodeBlock>{f.payload}</CodeBlock>
          </Section>

          {/* Remediation */}
          <Section title="Remediation">
            {f.remediationSteps?.length > 0 ? (
              <ol className="list-decimal list-inside space-y-1">
                {f.remediationSteps.map((s, i) => <li key={i}>{s}</li>)}
              </ol>
            ) : (
              <p>{f.remediation}</p>
            )}
          </Section>

          {/* CVSS vector */}
          {f.cvssVector && (
            <Section title="CVSS Vector">
              <CodeBlock>{f.cvssVector}</CodeBlock>
            </Section>
          )}
        </div>
      )}
    </div>
  );
}

function Section({ title, children }) {
  return (
    <div>
      <p className="text-gray-500 uppercase tracking-widest text-[10px] mb-1">{title}</p>
      {children}
    </div>
  );
}

function CodeBlock({ children }) {
  return (
    <pre className="bg-gray-800 rounded p-3 text-xs text-green-300 overflow-x-auto whitespace-pre-wrap break-all">
      {children}
    </pre>
  );
}
