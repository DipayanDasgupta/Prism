/**
 * prism/server/services/gemini.js
 * ────────────────────────────────
 * AI-powered finding triage using the Google Gemini API (Gemini Flash).
 */

"use strict";

const { GoogleGenerativeAI } = require("@google/generative-ai");

// Initialise the Gemini Client
const genAI = new GoogleGenerativeAI(process.env.GEMINI_API_KEY);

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
 * Triage raw vulnerability findings using gemini-2.5-flash
 * * @param {Array} findings 
 * @returns {Promise<Object>} Triaged structured payload
 */
async function triageFindings(findings) {
  if (!findings || findings.length === 0) {
    return {
      triaged: [],
      executiveSummary: "No security vulnerabilities were identified during automated pipeline orchestration.",
      riskRating: "None",
    };
  }

  try {
    // Force structured JSON output using gemini-2.5-flash
    const model = genAI.getGenerativeModel({
      model: "gemini-2.5-flash",
      systemInstruction: SYSTEM_PROMPT,
      generationConfig: { responseMimeType: "application/json" }
    });

    const userMessage = `
Raw Scanner Findings to evaluate:
${JSON.stringify(findings, null, 2)}

Process these items and match the requested structural schema perfectly.
`.trim();

    const result = await model.generateContent(userMessage);
    const responseText = result.response.text();
    
    return JSON.parse(responseText);
  } catch (error) {
    console.error("[PRISM AI ERROR] Error during Gemini triage processing:", error);
    // Graceful fallback structure if something goes wrong
    return {
      triaged: findings.map((f, index) => ({
        id: index,
        falsePositive: false,
        exploitabilityScore: f.severity === "High" ? 8.5 : 5.0,
        cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        attackNarrative: `Automated analysis for ${f.type} payload execution encountered an internal triage error.`,
        remediationSteps: [f.remediation || "Review implementation source validation logic safely."],
        owasp: f.type === "SQLi" ? "A03:2021 – Injection" : "A03:2021 – Injection"
      })),
      executiveSummary: "Automated scan run completed successfully, but AI enrichment processing fell back to local schema values.",
      riskRating: "High"
    };
  }
}

/**
 * Ask Gemini Flash to generate context-aware XSS or SQLi payloads for a target.
 *
 * @param {"XSS"|"SQLi"} vulnType
 * @param {string}       context    Short description of the injection point
 * @returns {Promise<string[]>}     Array of payload strings
 */
async function generatePayloads(vulnType, context) {
  try {
    const model = genAI.getGenerativeModel({
      model: "gemini-3.1-flash",
      generationConfig: { responseMimeType: "application/json" }
    });

    const prompt = `
You are assisting an authorised penetration test against OWASP Juice Shop.
Generate 5 targeted ${vulnType} payloads for the following injection point:

"${context}"

Consider the context carefully (parameter type, response format, likely DB).
Return ONLY a raw JSON array string containing the 5 payload strings. Do not add keys.
`.trim();

    const result = await model.generateContent(prompt);
    return JSON.parse(result.response.text());
  } catch (error) {
    console.error("[PRISM AI ERROR] Failed payload generation fallback loop:", error);
    return vulnType === "XSS" 
      ? ["<script>alert(1)</script>", "'><script>alert(1)</script>"] 
      : ["'", "1' OR '1'='1"];
  }
}

module.exports = { triageFindings, generatePayloads };