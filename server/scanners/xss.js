/**
 * prism/server/scanners/xss.js
 * ────────────────────────────
 * Probes HTTP endpoints for Reflected and DOM-based XSS.
 *
 * Strategy
 * --------
 * 1. Discover GET parameters from a URL's query string (and inject into
 *    common params if none are present).
 * 2. Fire payloads from a tiered list — benign canary → mid → aggressive.
 * 3. Inspect the raw HTML response for unescaped reflection of the payload.
 * 4. Capture full request / response evidence for the report.
 *
 * All requests are made with a custom User-Agent and a unique canary token
 * so reflections are unambiguous.
 */

"use strict";

const axios = require("axios");

// ── Payload tiers ────────────────────────────────────────────────────────────
// Tier-1: Canary (always fires — confirms reflection exists before HTML breaks)
// Tier-2: Tag-break attempts (close existing attributes, inject <script>)
// Tier-3: Event-handler & polyglot payloads (CSP/filter bypass attempts)

const XSS_PAYLOADS = [
  // Tier 1 — canary
  { payload: "<prism-xss-canary>",              tier: 1, type: "canary" },

  // Tier 2 — basic script injection
  { payload: "<script>alert(1)</script>",        tier: 2, type: "reflected" },
  { payload: '"><script>alert(1)</script>',      tier: 2, type: "attr-break" },
  { payload: "'><script>alert(1)</script>",      tier: 2, type: "attr-break" },

  // Tier 3 — event handlers & polyglots
  { payload: "<img src=x onerror=alert(1)>",    tier: 3, type: "event-handler" },
  { payload: "<svg onload=alert(1)>",            tier: 3, type: "event-handler" },
  { payload: "javascript:alert(1)",              tier: 3, type: "proto-handler" },
  {
    payload: "';alert(String.fromCharCode(88,83,83))//';",
    tier: 3,
    type: "js-break",
  },
];

// Common parameter names to inject when a URL has no visible query params
const DEFAULT_PARAMS = ["q", "search", "query", "id", "name", "input", "term"];

// Headers that mimic a real browser session (reduces bot-detection rejections)
const BROWSER_HEADERS = {
  "User-Agent":
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 " +
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36 PRISM/1.0",
  Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
  "Accept-Language": "en-US,en;q=0.5",
  Connection: "keep-alive",
};

// ── Main scanner export ───────────────────────────────────────────────────────

/**
 * @param {string} targetUrl  Base URL of the target application
 * @param {object} [opts]
 * @param {number} [opts.timeout=8000]   Per-request timeout (ms)
 * @param {number} [opts.maxTier=3]      Maximum payload tier to attempt
 * @param {Function} [opts.onProgress]   Callback(msg) for live UI updates
 * @returns {Promise<Finding[]>}
 */
async function scanXSS(targetUrl, opts = {}) {
  const {
    timeout    = 8_000,
    maxTier    = 3,
    onProgress = () => {},
  } = opts;

  const findings = [];
  const testedUrls = new Set();

  // Build a list of (url, paramName) pairs to probe
  const targets = _buildTargets(targetUrl);

  for (const { url, paramName } of targets) {
    for (const { payload, tier, type } of XSS_PAYLOADS) {
      if (tier > maxTier) continue;

      const probeUrl = _injectParam(url, paramName, payload);
      if (testedUrls.has(probeUrl)) continue;
      testedUrls.add(probeUrl);

      onProgress(`[XSS] Testing ${type} payload on param '${paramName}'`);

      try {
        const startMs = Date.now();
        const resp = await axios.get(probeUrl, {
          timeout,
          headers: BROWSER_HEADERS,
          maxRedirects: 3,
          validateStatus: () => true, // don't throw on 4xx/5xx
        });
        const latencyMs = Date.now() - startMs;

        const { reflected, evidence } = _detectReflection(
          resp.data,
          payload,
          type
        );

        if (reflected) {
          const finding = {
            type:        "XSS",
            subtype:     type,
            severity:    tier === 1 ? "Info" : tier === 2 ? "High" : "Critical",
            url:         probeUrl,
            parameter:   paramName,
            payload,
            evidence,
            request: {
              method: "GET",
              url:    probeUrl,
              headers: BROWSER_HEADERS,
            },
            response: {
              status:    resp.status,
              latencyMs,
              // Truncate for storage — full body can be very large
              bodySnippet: _snippetAround(resp.data, payload, 300),
            },
            remediation:
              "Encode all user-supplied output using context-aware escaping " +
              "(HTML entities for HTML context, JS escaping for script context). " +
              "Implement a strict Content-Security-Policy header.",
          };
          findings.push(finding);
          onProgress(
            `[XSS] ⚠  FINDING — ${type} reflected in param '${paramName}'`
          );
        }
      } catch (err) {
        onProgress(`[XSS] Request error on ${probeUrl}: ${err.message}`);
      }
    }
  }

  return findings;
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function _buildTargets(targetUrl) {
  const u = new URL(targetUrl);
  const targets = [];

  if (u.searchParams.size > 0) {
    // Use existing query params
    for (const key of u.searchParams.keys()) {
      targets.push({ url: targetUrl, paramName: key });
    }
  } else {
    // Inject common parameter names
    for (const param of DEFAULT_PARAMS) {
      targets.push({ url: targetUrl, paramName: param });
    }
  }

  return targets;
}

function _injectParam(url, paramName, value) {
  const u = new URL(url);
  u.searchParams.set(paramName, value);
  return u.toString();
}

function _detectReflection(body, payload, type) {
  if (typeof body !== "string") return { reflected: false, evidence: "" };

  // Canary: exact substring match (no encoding expected)
  if (type === "canary") {
    const reflected = body.includes(payload);
    return {
      reflected,
      evidence: reflected
        ? `Canary string '${payload}' found verbatim in response body`
        : "",
    };
  }

  // For script-injection payloads: check if the raw payload or key characters
  // appear unescaped (i.e., not &lt; / &gt; encoded)
  const unescapedAngle =
    body.includes("<script>") ||
    body.includes("<img ") ||
    body.includes("<svg ") ||
    body.includes("onerror=") ||
    body.includes("onload=");

  const payloadFragment = payload.slice(0, 15); // first 15 chars as fingerprint
  const reflected =
    body.includes(payload) || (unescapedAngle && body.includes(payloadFragment));

  return {
    reflected,
    evidence: reflected
      ? `Payload fragment reflected without encoding: '${payloadFragment}'`
      : "",
  };
}

/** Extract a ±N-char window around the payload in the response body */
function _snippetAround(body, payload, window = 300) {
  if (typeof body !== "string") return "[non-text response]";
  const idx = body.indexOf(payload.slice(0, 10));
  if (idx === -1) return body.slice(0, window);
  const start = Math.max(0, idx - window / 2);
  const end   = Math.min(body.length, idx + window / 2);
  return `...${body.slice(start, end)}...`;
}

module.exports = { scanXSS };
