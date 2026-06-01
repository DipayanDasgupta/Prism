# ▲ PRISM
### Proactive Reconnaissance & Injection Scanning Module

> An AI-augmented web vulnerability scanner built for OWASP Juice Shop.  
> Developed as part of the **CyberNX Cybersecurity Application Development Intern** evaluation.

![Stack](https://img.shields.io/badge/Stack-MERN-61DAFB?style=flat-square&logo=react)
![AI](https://img.shields.io/badge/AI-Gemini%202.5%20Flash-4285F4?style=flat-square&logo=google)
![License](https://img.shields.io/badge/Use-Authorised%20Testing%20Only-red?style=flat-square)

---

## What is PRISM?

PRISM is a full-stack MERN web application that automates the detection of two of the most critical OWASP Top-10 vulnerability classes — **SQL Injection (A03:2021)** and **Cross-Site Scripting (A03/A07)** — against deliberately vulnerable web targets.

It is not a passive scanner or port analyser. PRISM actively fires crafted HTTP requests, analyses raw responses for injection signals, and pipes all evidence through **Google Gemini 2.5 Flash** for AI-powered triage, CVSS scoring, and prioritised remediation — all displayed in a real-time React dashboard.

---

## Features

- **Active SQL Injection Probing** — error-based, UNION-based, boolean-based, auth-bypass, and time-based blind techniques across GET parameters and POST JSON bodies
- **Active XSS Probing** — tiered payload list targeting reflected and DOM-based XSS across URL parameters
- **Real-time Log Stream** — Socket.io pushes every scan event to the UI as it happens, no polling
- **AI Triage via Gemini Flash** — post-scan, all findings are sent to Gemini 2.5 Flash which returns structured JSON containing:
  - False-positive classification
  - Exploitability score (0.0 – 10.0)
  - CVSS v3.1 vector string
  - Attacker-perspective narrative
  - Prioritised remediation steps
  - OWASP Top-10 category mapping
  - Executive summary + overall risk rating
- **AI Payload Generation** — ask Gemini to generate context-aware XSS or SQLi payloads for a specific injection point
- **Scan History** — all scans and findings are persisted to MongoDB and accessible from the sidebar
- **Evidence per Finding** — every finding includes the exact HTTP request, response status, latency, and body snippet

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        PRISM Architecture                        │
├──────────────────┬──────────────────────────────────────────────┤
│  React Frontend  │  Vite + Tailwind + Socket.io-client           │
│  (port 5173)     │  ScanForm, LogStream, FindingsPanel           │
├──────────────────┼──────────────────────────────────────────────┤
│  Express Backend │  Node 20 + Express 4 + Socket.io              │
│  (port 4000)     │  /api/scan/start  → launches async pipeline   │
│                  │  /api/scan/:id    → poll results               │
│                  │  /api/scan/payloads → AI payload gen           │
├──────────────────┼──────────────────────────────────────────────┤
│  Scan Modules    │  scanners/xss.js  — XSS prober                │
│                  │  scanners/sqli.js — SQLi prober                │
├──────────────────┼──────────────────────────────────────────────┤
│  AI Layer        │  services/gemini.js                           │
│                  │  Gemini 2.5 Flash (responseMimeType: JSON)     │
├──────────────────┼──────────────────────────────────────────────┤
│  Database        │  MongoDB 7 + Mongoose                         │
│                  │  Scan sessions + Finding documents             │
├──────────────────┼──────────────────────────────────────────────┤
│  Target          │  OWASP Juice Shop v16 (Docker or npm)         │
│  (port 3000)     │  Deliberately vulnerable Node.js/SQLite app    │
└──────────────────┴──────────────────────────────────────────────┘
```

---

## Directory Structure

```
prism/
├── docker-compose.yml          # Spins up Juice Shop + MongoDB
├── package.json                # Root: runs server + client concurrently
├── .gitignore
│
├── server/
│   ├── index.js                # Express app + Socket.io server
│   ├── package.json
│   ├── .env.example            # Copy to .env — add your Gemini key here
│   ├── routes/
│   │   └── scan.js             # Scan orchestration pipeline
│   ├── scanners/
│   │   ├── xss.js              # Reflected + DOM XSS prober
│   │   └── sqli.js             # Error / UNION / auth-bypass / time-blind SQLi
│   ├── services/
│   │   └── gemini.js           # Gemini 2.5 Flash — triage + payload gen
│   └── models/
│       ├── Scan.js             # Mongoose scan session schema
│       └── Finding.js          # Mongoose finding schema
│
└── client/
    ├── index.html
    ├── package.json
    ├── vite.config.js
    ├── tailwind.config.js
    ├── postcss.config.js
    ├── .env.example
    └── src/
        ├── main.jsx
        ├── index.css
        ├── App.jsx
        └── components/
            ├── ScanForm.jsx        # Target URL input + module toggles
            ├── ScanHistory.jsx     # Past scans sidebar
            ├── LogStream.jsx       # Live Socket.io log feed
            └── FindingsPanel.jsx   # Findings cards with full AI triage
```

---

## Prerequisites

- Node.js ≥ 20 and npm ≥ 9
- MongoDB running locally **or** a free [MongoDB Atlas](https://www.mongodb.com/atlas) cluster
- OWASP Juice Shop running on port 3000 (see below)
- A **Gemini API key** from [Google AI Studio](https://aistudio.google.com/app/apikey) — starts with `AIzaSy`

---

## Setup & Installation

### Step 1 — Clone the repository

```bash
git clone https://github.com/DipayanDasgupta/Prism.git
cd Prism
```

### Step 2 — Start OWASP Juice Shop (the scan target)

**Option A — Docker (recommended):**
```bash
docker-compose up -d
```
This also starts MongoDB automatically.

**Option B — npm (no Docker needed):**
```bash
npm install -g @juice-shop/juice-shop
juice-shop
# Juice Shop is now running at http://localhost:3000
```

### Step 3 — Configure environment variables

```bash
cp server/.env.example server/.env
```

Edit `server/.env`:
```env
PORT=4000
MONGO_URI=mongodb://localhost:27017/prism
GEMINI_API_KEY=AIzaSyYourActualKeyFromAIStudio
```

```bash
cp client/.env.example client/.env
# Default value http://localhost:4000 works as-is
```

### Step 4 — Install all dependencies

```bash
npm install              # installs concurrently at root
npm run install:all      # installs server/ and client/ deps
```

### Step 5 — Launch PRISM

```bash
npm run dev
```

Open **http://localhost:5173** in your browser.

---

## Running a Scan

1. Target URL is pre-filled as `http://localhost:3000`
2. Both **XSS** and **SQLi** modules are enabled by default
3. Click **▶ Launch Scan**
4. Watch the live log stream — completes in ~60–90 seconds
5. Findings appear below with full evidence and AI triage

### Expected findings against Juice Shop

| # | Type | Endpoint | Severity | CVSS-E |
|---|------|----------|----------|--------|
| 1 | SQLi — UNION dump | `GET /rest/products/search?q='))--` | **Critical** | 9.1 |
| 2 | SQLi — Auth bypass | `POST /rest/user/login` | **Critical** | 9.8 |
| 3 | XSS — Reflected | `GET /rest/products/search?q=<script>` | **High** | 7.4 |
| 4 | XSS — DOM-based | `/#/search?q=<iframe src="javascript:...">` | **High** | 6.9 |

---

## How the AI Triage Works

After all scanner modules complete, PRISM sends the full finding set to **Gemini 2.5 Flash** in a single structured API call. The model is configured with `responseMimeType: "application/json"` — it cannot reply with anything other than valid JSON.

The system prompt instructs Gemini to act as a senior red-team analyst reviewing output from an authorised pentest. It returns:

```json
{
  "triaged": [
    {
      "id": 0,
      "falsePositive": false,
      "exploitabilityScore": 9.8,
      "cvssVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
      "attackNarrative": "Unauthenticated attacker injects OR 1=1 into the email field...",
      "remediationSteps": ["Use parameterised queries", "Disable verbose DB errors"],
      "owasp": "A03:2021 – Injection"
    }
  ],
  "executiveSummary": "Two critical SQL injection vulnerabilities...",
  "riskRating": "Critical"
}
```

A second AI endpoint (`POST /api/scan/payloads`) lets you ask Gemini to generate context-aware payloads for any injection point on the fly.

---

## Prior Work — ARCA

Before PRISM, I built **ARCA** (Automated Red-team & Cyber-reconnaissance Agent) — an autonomous security research platform where an LLM plans recon steps, selects tools, and synthesises findings across iterations.

| | ARCA | PRISM |
|---|---|---|
| Approach | Autonomous agentic loop | Deterministic scan modules |
| Scope | Network recon + CVE research | Web app XSS + SQLi |
| AI role | Planning + tool selection | Triage + payload generation |
| Output | Markdown research report | Structured JSON + React dashboard |

→ [github.com/DipayanDasgupta/arca](https://github.com/DipayanDasgupta/arca)

---

## Security Notice

> PRISM fires real exploit payloads. **Only run it against systems you own or have explicit written authorisation to test.** All development and testing was performed exclusively against OWASP Juice Shop — a deliberately vulnerable application built for security training.

---

## What's Next

- [ ] Playwright headless-browser XSS confirmation with screenshots
- [ ] IDOR module targeting Juice Shop's `/api/users/:id` endpoint
- [ ] JWT `alg:none` attack module (A02 Cryptographic Failures)
- [ ] PDF report export from the React dashboard
- [ ] Authenticated scan mode (accept session token to probe behind-login endpoints)