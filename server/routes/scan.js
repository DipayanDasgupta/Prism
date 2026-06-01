/**
 * prism/server/routes/scan.js
 * ────────────────────────────
 * POST /api/scan/start   — kick off a new scan
 * GET  /api/scan/:id     — poll scan status + findings
 * GET  /api/scan/        — list all past scans
 * POST /api/scan/payloads — ask Claude to generate payloads for a context
 */
"use strict";

const express  = require("express");
const router   = express.Router();

const Scan    = require("../models/Scan");
const Finding = require("../models/Finding");
const { scanXSS }          = require("../scanners/xss");
const { scanSQLi }         = require("../scanners/sqli");
const { triageFindings, generatePayloads } = require("../services/gemini");

// ── POST /api/scan/start ─────────────────────────────────────────────────────
router.post("/start", async (req, res) => {
  const { targetUrl, modules = ["xss", "sqli"] } = req.body;

  if (!targetUrl) {
    return res.status(400).json({ error: "targetUrl is required" });
  }

  // Validate URL
  try { new URL(targetUrl); }
  catch { return res.status(400).json({ error: "Invalid targetUrl" }); }

  // Create scan record
  const scan = await Scan.create({ targetUrl, modules, status: "queued" });
  const io   = req.app.get("io");

  // Run scan asynchronously — return scan ID immediately
  res.status(202).json({ scanId: scan._id, status: "queued" });

  // ── Async scan pipeline ────────────────────────────────────────────────────
  setImmediate(async () => {
    const emit = (msg) => io.emit(`scan:${scan._id}:log`, { msg, ts: Date.now() });

    try {
      await Scan.findByIdAndUpdate(scan._id, {
        status: "running",
        startedAt: new Date(),
      });
      io.emit(`scan:${scan._id}:status`, { status: "running" });

      const allFindings = [];

      const opts = {
        timeout:    10_000,
        onProgress: emit,
      };

      // ── XSS module ────────────────────────────────────────────────────────
      if (modules.includes("xss")) {
        emit("▶ Starting XSS scan...");
        const xssFindings = await scanXSS(targetUrl, opts);
        emit(`✓ XSS scan complete — ${xssFindings.length} finding(s)`);
        allFindings.push(...xssFindings);
      }

      // ── SQLi module ───────────────────────────────────────────────────────
      if (modules.includes("sqli")) {
        emit("▶ Starting SQLi scan...");
        const sqliFindings = await scanSQLi(targetUrl, opts);
        emit(`✓ SQLi scan complete — ${sqliFindings.length} finding(s)`);
        allFindings.push(...sqliFindings);
      }

      // ── Persist raw findings ──────────────────────────────────────────────
      const savedFindings = await Finding.insertMany(
        allFindings.map((f) => ({ ...f, scanId: scan._id }))
      );

      emit("▶ Sending findings to Claude for AI triage...");

      // ── AI triage ─────────────────────────────────────────────────────────
      let triageReport = { executiveSummary: "Triage unavailable.", riskRating: "Medium", triaged: [] };
      try {
        triageReport = await triageFindings(allFindings);
        emit("✓ AI triage complete");

        // Patch each finding with AI data
        for (const t of triageReport.triaged) {
          const dbFinding = savedFindings[t.id];
          if (!dbFinding) continue;
          await Finding.findByIdAndUpdate(dbFinding._id, {
            falsePositive:       t.falsePositive,
            exploitabilityScore: t.exploitabilityScore,
            cvssVector:          t.cvssVector,
            attackNarrative:     t.attackNarrative,
            remediationSteps:    t.remediationSteps,
            owasp:               t.owasp,
          });
        }
      } catch (aiErr) {
        emit(`⚠ AI triage error: ${aiErr.message} — raw findings preserved`);
      }

      // ── Finalise scan ─────────────────────────────────────────────────────
      await Scan.findByIdAndUpdate(scan._id, {
        status:          "completed",
        completedAt:     new Date(),
        findingCount:    allFindings.length,
        executiveSummary: triageReport.executiveSummary,
        riskRating:      triageReport.riskRating,
      });

      io.emit(`scan:${scan._id}:status`, {
        status:       "completed",
        findingCount: allFindings.length,
        riskRating:   triageReport.riskRating,
      });
      emit("🏁 Scan complete.");

    } catch (err) {
      console.error("[PRISM] Scan pipeline error:", err);
      await Scan.findByIdAndUpdate(scan._id, {
        status: "error",
        error:  err.message,
      });
      io.emit(`scan:${scan._id}:status`, { status: "error", error: err.message });
    }
  });
});

// ── GET /api/scan/:id ─────────────────────────────────────────────────────────
router.get("/:id", async (req, res) => {
  const scan     = await Scan.findById(req.params.id);
  if (!scan) return res.status(404).json({ error: "Scan not found" });

  const findings = await Finding.find({ scanId: scan._id }).lean();
  res.json({ scan, findings });
});

// ── GET /api/scan/ ────────────────────────────────────────────────────────────
router.get("/", async (_req, res) => {
  const scans = await Scan.find().sort({ createdAt: -1 }).limit(50);
  res.json(scans);
});

// ── POST /api/scan/payloads ───────────────────────────────────────────────────
router.post("/payloads", async (req, res) => {
  const { vulnType, context } = req.body;
  if (!vulnType || !context) {
    return res.status(400).json({ error: "vulnType and context are required" });
  }
  try {
    const payloads = await generatePayloads(vulnType, context);
    res.json({ payloads });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
