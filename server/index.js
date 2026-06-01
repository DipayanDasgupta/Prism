/**
 * PRISM — Proactive Reconnaissance & Injection Scanning Module
 * Express backend: scan orchestration, findings API, AI triage
 *
 * Author: Dipayan Dasgupta
 * Target: OWASP Juice Shop (deliberately vulnerable app)
 */

const express = require("express");
const cors    = require("cors");
const mongoose = require("mongoose");
const { createServer } = require("http");
const { Server }       = require("socket.io");

const scanRouter = require("./routes/scan");

const app    = express();
const httpServer = createServer(app);
const io     = new Server(httpServer, { cors: { origin: "*" } });

// Attach socket.io instance so route handlers can emit scan progress
app.set("io", io);

// ── Middleware ──────────────────────────────────────────────────────────────
app.use(cors());
app.use(express.json());

// ── Database ────────────────────────────────────────────────────────────────
mongoose
  .connect(process.env.MONGO_URI || "mongodb://localhost:27017/prism")
  .then(() => console.log("[PRISM] MongoDB connected"))
  .catch((err) => console.error("[PRISM] MongoDB error:", err.message));

// ── Routes ──────────────────────────────────────────────────────────────────
app.use("/api/scan", scanRouter);

app.get("/api/health", (_req, res) =>
  res.json({ status: "ok", service: "PRISM", version: "1.0.0" })
);

// ── Start ───────────────────────────────────────────────────────────────────
const PORT = process.env.PORT || 4000;
httpServer.listen(PORT, () =>
  console.log(`[PRISM] Server running on http://localhost:${PORT}`)
);

module.exports = { app, io };
