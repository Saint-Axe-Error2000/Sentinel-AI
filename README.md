# SENTINEL AI

**Evidence-grounded cybersecurity threat detection and risk correlation platform combining deterministic analysis engines with structured Gemini AI interpretation.**

> **Hackathon Context**: Developed for **PromptWars × Vantix AI** by **Hack2Skill**.  
> **Project Status**: Functional MVP codebase (local/Docker architecture). Live cloud deployment and automated test execution results **[Needs Confirmation]** pending verification in your runtime environment.

---

## Table of Contents

- [A. Project Identity](#a-project-identity)
- [B. The Problem](#b-the-problem)
- [C. The Solution](#c-the-solution)
- [D. Key Features](#d-key-features)
- [E. How It Works](#e-how-it-works)
- [F. Technology Stack](#f-technology-stack)
- [G. Project Structure](#g-project-structure)
- [H. Installation and Setup](#h-installation-and-setup)
- [I. Usage Guide](#i-usage-guide)
- [J. Testing](#j-testing)
- [K. Security and Privacy](#k-security-and-privacy)
- [L. Deployment](#l-deployment)
- [M. Limitations and Roadmap](#m-limitations-and-roadmap)
- [N. AI Development Methodology](#n-ai-development-methodology)
- [O. Contribution and License](#o-contribution-and-license)
- [P. Acknowledgements](#p-acknowledgements)

---

## A. Project Identity

| Attribute | Details |
| :--- | :--- |
| **Project Name** | SENTINEL AI |
| **Category** | Cybersecurity & Digital Threat Intelligence |
| **Hackathon** | PromptWars × Vantix AI (Hack2Skill) |
| **Default / Supported Languages** | French (`fr`, default) and English (`en`) |
| **Regional Focus** | Cameroon & Francophone Africa (globally extensible brand/domain registry) |
| **Status** | MVP implementation (`v0.1.0` in `package.json` — **[Needs Confirmation]** against live repo) |

SENTINEL AI is a structured digital threat assessment platform designed to inspect suspicious messages, URLs, uploaded documents, screenshots, and incident reports. Rather than acting as an unconstrained chatbot, it executes a deterministic multi-module inspection pipeline first, correlates independent signals into plausible attack scenarios, computes an explainable risk score separately from evidence confidence, and optionally uses Google Gemini to translate technical findings into plain-language guidance.

---

## B. The Problem

Individuals, online merchants, students, and small businesses face recurring digital fraud across SMS, messaging apps, and email—particularly in high-growth Mobile Money ecosystems such as Cameroon and Francophone Africa. Based on the detection rules implemented in SENTINEL AI, the platform specifically addresses:

1. **Spoofed Mobile Money Payment Confirmations**: Fake transfer alerts pressuring online merchants to hand over goods before checking their actual balance, often paired with phishing links asking for a PIN.
2. **Credential & Brand Phishing URLs**: Lookalike domains, Punycode (`xn--`) homograph risks, raw IP URLs, URL shorteners, unencrypted HTTP links, and sensitive query parameters (`?pin=`, `?otp=`, `?session=`).
3. **Advance-Fee & Fake Recruitment Scams**: Fraudulent job or NGO offers promising guaranteed salaries without interviews while demanding upfront Mobile Money processing fees.
4. **Social Engineering & Coercive Language**: Artificial urgency, threats of imminent account suspension, unrealistic prize/bonus lures, and requests for PINs, passwords, or OTPs.
5. **Deceptive Attachments**: Files with spoofed extensions (e.g., an executable renamed `.pdf`) or PDF files containing active dictionary tokens (`/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`).

At the same time, naive keyword filters often create false positives simply because a legitimate message mentions "Mobile Money" or local cities—requiring contextual correlation rather than single-word blocking.

---

## C. The Solution

SENTINEL AI separates **deterministic evidence extraction** from **AI explanation**:

- **Target Users**: Everyday individuals, students, online merchants, small businesses, and digital service providers.
- **Evidence Provenance**: Every finding is tagged as `confirmed_technical`, `observed_indicator`, `ai_hypothesis`, or `unverified`.
- **Context-Aware Regional Logic**: Mentioning Mobile Money (e.g., Orange Money, MTN MoMo) or Cameroon does **not** raise the risk score on its own; risk increases only when behavioral manipulation, technical URL anomalies, or official-domain mismatches are observed.
- **No Fabricated Telemetry**: If optional external threat feeds (Google Safe Browsing, VirusTotal) or Gemini are unconfigured, the system explicitly reports them as `not_configured` / unavailable and continues operating deterministically.

---

## D. Key Features

### Implemented Features (in Reference Architecture)
- **Multi-Input Threat Scanner**: Supports plain text/SMS/WhatsApp messages, URLs/domains, screenshots (`png`, `jpg`, `webp`), documents (`pdf`, `txt`), and structured incident reports.
- **Deterministic NLP Message Engine**: Multi-pattern regex matching across French and English for urgency, intimidation, credential/OTP harvesting, unrealistic rewards, spoofed payment releases, advance fees, and atypical recruitment.
- **URL & Anti-SSRF Structural Engine**: Validates URLs, blocks localhost/private/link-local/cloud-metadata targets (`169.254.169.254`, `127.0.0.1`, RFC1918, `::1`), detects lookalike domains via Levenshtein distance and brand-token matching, flags raw IPs, Punycode, shorteners, non-standard ports, and embedded `@` credentials.
- **Impersonation Verification Engine**: Compares referenced organizations (`shared/trustedRegistry.ts`) against official domains, marking claims without URLs as `unverified_claim` rather than assuming impersonation.
- **Passive File Risk Analyzer**: Validates magic bytes vs. file extension and declared MIME type, scans plain-text and passive PDF byte streams for embedded URLs and active PDF tokens (`/JavaScript`, `/OpenAction`, `/Launch`) without executing files.
- **Threat Correlation Engine**: Connects independent indicators across modules into named scenarios (`CORR-PHISH-01`, `CORR-MOMO-02`, `CORR-FILE-03`) with preconditions, impact, confidence, and unresolved questions.
- **Explainable Risk & Confidence Scoring**: Deduplicates findings by `dedupKey`, scores `0–100` (`low`, `guarded`, `moderate`, `high`, `critical`), and calculates `confidence` and `evidenceQuality` independently.
- **AI Security Advisor (Gemini)**: Server-side `@google/genai` integration using strict JSON Schema validation (`Zod`), `<untrusted_submission>` prompt-injection delimiters, explicit timeout handling, and contextual follow-up Q&A.
- **Bilingual UI & Demonstration Mode**: French (default) and English switcher, real-history dashboard (no synthetic global stats), Threat Intelligence provenance view, history search/filter/delete, and 5 reproducible `DEMO DATA` scenarios (A–E, including benign control Scenario E).

### Optional / Credential-Dependent Features
- **Google Safe Browsing v4 & VirusTotal v3 Lookups**: Implemented as optional adapters in `security-engine/urlEngine.ts`; executed only when API keys are set in environment variables.

### Planned / Not Yet Implemented
- **OCR / Multimodal Screenshot Text Extraction**: Screenshots undergo file signature/extension inspection, but automatic OCR is not implemented; users must supply accompanying text for semantic inspection.
- **Compressed PDF Stream Decompression (`FlateDecode`)**: Only uncompressed ASCII/latin1 URLs and active tokens are inspected statically.
- **Multi-User Authentication & Managed Database**: Current persistence uses an atomic local JSON file (`JsonFileAnalysisStore`) without per-user authentication.

---

## E. How It Works

1. **Intake (`POST /api/analyze`)**: Express validates input via `AnalyzeInputSchema` (Zod) and receives optional uploads in memory via Multer (`5 MB` default cap).
2. **File Inspection (if attached)**: `fileEngine.ts` verifies magic bytes vs. extension/MIME and passively scans `.txt` or `.pdf` byte streams.
3. **Normalization & Extraction**: `normalization.ts` extracts URLs, `+237` / regional phone patterns, and currency amounts (`FCFA`, `XAF`, `USD`, `EUR`).
4. **Parallel Domain Analysis**: `messageEngine.ts`, `urlEngine.ts`, and `impersonationEngine.ts` generate deduplicatable `SecurityFinding` items.
5. **Correlation**: `correlationEngine.ts` links findings across categories into coherent attack scenarios.
6. **Risk Assessment**: `riskEngine.ts` deduplicates findings, sums weights + correlation bonus (capped at `100`), and separates severity from confidence/evidence quality.
7. **AI Interpretation**: `geminiAdvisor.ts` sends structured deterministic findings (never raw system secrets) plus delimited untrusted text to Gemini, validating the JSON response with `AiInterpretationSchema`. If Gemini is unconfigured or times out, deterministic results are still returned.
8. **Persistence & Display**: `storage.ts` saves the `AnalysisReport` to disk (`DATA_FILE_PATH`) and returns it to the React command center.

```mermaid
flowchart TD
    UI[React Frontend<br/>frontend/App.tsx] -->|POST /api/analyze| API[Express API<br/>backend/server.ts]
    API --> ORCH[SentinelOrchestrator<br/>security-engine/orchestrator.ts]

    ORCH -->|if file| FILE[FileRiskAnalyzer<br/>fileEngine.ts]
    ORCH --> NORM[Normalization & Extraction<br/>normalization.ts]

    NORM --> MSG[MessageIntelligenceEngine<br/>messageEngine.ts]
    NORM --> URL[UrlPhishingEngine + SSRF Guard<br/>urlEngine.ts]
    URL -.->|optional if API keys set| EXT[Google Safe Browsing / VirusTotal]
    URL --> IMP[ImpersonationEngine<br/>impersonationEngine.ts]

    MSG --> CORR[CorrelationEngine<br/>correlationEngine.ts]
    URL --> CORR
    IMP --> CORR
    FILE --> CORR

    CORR --> RISK[RiskAssessmentEngine<br/>riskEngine.ts]
    RISK --> GEM[Gemini Security Advisor<br/>ai/geminiAdvisor.ts]
    GEM -.->|optional / graceful fallback| GAPI[(Google Gemini API)]

    GEM --> STORE[JsonFileAnalysisStore<br/>backend/storage.ts]
    STORE --> UI
