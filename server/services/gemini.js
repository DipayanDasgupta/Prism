/**
 * prism/server/services/gemini.js
 * ────────────────────────────────
 * AI-powered finding triage using the new @google/genai SDK and Gemini 3.5 Flash.
 */
"use strict";

// 1. Force environment variable loading first!
require("dotenv").config(); 

// 2. Import the SDK
const { GoogleGenAI } = require("@google/genai");

// 3. Instantiate the client explicitly passing the key
const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });

const SYSTEM_PROMPT = `
You are a senior web application penetration tester conducting an authorised
assessment against OWASP Juice Shop — a deliberately vulnerable training target.
Your role is to review raw scanner findings, eliminate false positives,
score each issue for exploitability, and write concise remediation guidance.

Respond ONLY with a valid JSON object matching this schema:
{
  "triaged": [
    {
      "id": <integer>,
      "falsePositive": <boolean>,
      "exploitabilityScore": <float 0.0-10.0>,
      "cvssVector": <string>,
      "attackNarrative": <string max 100 words>,
      "remediationSteps": [<string>, ...],
      "owasp": <string e.g. "A03:2021 – Injection">
    }
  ],
  "executiveSummary": <string max 150 words>,
  "riskRating": <string "Critical" | "High" | "Medium" | "Low" | "None">
}
`.trim();

/**
 * Triage raw vulnerability findings using gemini-3.5-flash
 */
async function triageFindings(findings) {
  if (!findings || findings.length === 0) {
    return {
      triaged: [],
      executiveSummary: "No security vulnerabilities were identified.",
      riskRating: "None",
    };
  }

  const userMessage = `
Raw Scanner Findings to evaluate:
${JSON.stringify(findings, null, 2)}
`.trim();

  try {
    // Using the new v3.5 SDK architecture
    const response = await ai.models.generateContent({
      model: "gemini-3.1-flash",
      contents: userMessage,
      config: {
        systemInstruction: SYSTEM_PROMPT,
        responseMimeType: "application/json"
      }
    });

    // Parse the generated JSON directly from response.text
    return JSON.parse(response.text);

  } catch (error) {
    console.error("[PRISM AI ERROR] Gemini 3.5 SDK failure:", error);
    
    return {
      triaged: findings.map((f, index) => ({
        id: index,
        falsePositive: false,
        exploitabilityScore: 5.0,
        cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        attackNarrative: `AI processing failed. Manual review required.`,
        remediationSteps: ["Review implementation source validation logic safely."],
        owasp: "A03:2021 – Injection"
      })),
      executiveSummary: "Scan completed, but AI triage failed to connect.",
      riskRating: "High"
    };
  }
}

/**
 * Generate context-aware payloads using gemini-3.5-flash
 */
async function generatePayloads(vulnType, context) {
  const prompt = `
You are assisting an authorised penetration test against OWASP Juice Shop.
Generate 5 targeted ${vulnType} payloads for the following injection point: "${context}".
Consider the context carefully (parameter type, response format, likely DB).
Return ONLY a raw JSON array string containing the 5 payload strings. Do not add keys.
`.trim();

  try {
    const response = await ai.models.generateContent({
      model: "gemini-3.5-flash",
      contents: prompt,
      config: { 
        responseMimeType: "application/json" 
      }
    });

    return JSON.parse(response.text);
  } catch (error) {
    console.error("[PRISM AI ERROR] Payload generation failed:", error);
    return vulnType === "XSS" 
      ? ["<script>alert(1)</script>", "'><script>alert(1)</script>"] 
      : ["'", "1' OR '1'='1"];
  }
}

module.exports = { triageFindings, generatePayloads };