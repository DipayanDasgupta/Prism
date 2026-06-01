/**
 * prism/server/models/Finding.js
 * Mongoose schema for a single vulnerability finding
 */
"use strict";

const mongoose = require("mongoose");

const requestSchema = new mongoose.Schema({
  method:  { type: String, default: "GET" },
  url:     String,
  headers: mongoose.Schema.Types.Mixed,
  body:    mongoose.Schema.Types.Mixed,
}, { _id: false });

const responseSchema = new mongoose.Schema({
  status:      Number,
  latencyMs:   Number,
  bodySnippet: String,
}, { _id: false });

const findingSchema = new mongoose.Schema(
  {
    scanId:       { type: mongoose.Schema.Types.ObjectId, ref: "Scan", required: true },
    type:         { type: String, enum: ["XSS", "SQLi", "Auth", "IDOR"], required: true },
    subtype:      String,
    severity:     { type: String, enum: ["Info", "Low", "Medium", "High", "Critical"], default: "Medium" },
    url:          String,
    parameter:    String,
    payload:      String,
    evidence:     String,
    request:      requestSchema,
    response:     responseSchema,
    remediation:  String,
    // AI triage fields (populated after Claude analysis)
    falsePositive:        { type: Boolean, default: false },
    exploitabilityScore:  { type: Number, min: 0, max: 10 },
    cvssVector:           String,
    attackNarrative:      String,
    remediationSteps:     [String],
    owasp:                String,
  },
  { timestamps: true }
);

module.exports = mongoose.model("Finding", findingSchema);
