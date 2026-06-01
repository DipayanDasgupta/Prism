/**
 * prism/server/models/Scan.js
 * Mongoose schema for a full scan session
 */
"use strict";

const mongoose = require("mongoose");

const scanSchema = new mongoose.Schema(
  {
    targetUrl:        { type: String, required: true },
    status:           { type: String, enum: ["queued", "running", "completed", "error"], default: "queued" },
    modules:          { type: [String], default: ["xss", "sqli"] },
    startedAt:        Date,
    completedAt:      Date,
    findingCount:     { type: Number, default: 0 },
    // AI-generated executive summary
    executiveSummary: String,
    riskRating:       { type: String, enum: ["Critical", "High", "Medium", "Low", "None"] },
    error:            String,
  },
  { timestamps: true }
);

module.exports = mongoose.model("Scan", scanSchema);
