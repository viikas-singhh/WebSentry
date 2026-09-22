# WebSentry: Automated Web Security & Vulnerability Platform

<p align="center">
  <img src="apps/web/public/logo.svg" alt="WebSentry Logo" width="120" height="120" />
</p>

<p align="center">
  <strong>Full-spectrum, automated web security assessment platform for developers, QA engineers, and security teams.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Checks-20%20Active-FF0000?style=flat-square" alt="20 Checks" />
  <img src="https://img.shields.io/badge/Categories-4%20Standardized-0F0F0F?style=flat-square" alt="4 Categories" />
  <img src="https://img.shields.io/badge/Design%20System-Red%20Broadcast-FF0000?style=flat-square" alt="Red Broadcast" />
  <img src="https://img.shields.io/badge/Engine-Python%20FastAPI-065FD4?style=flat-square" alt="FastAPI" />
  <img src="https://img.shields.io/badge/Frontend-Next.js%2015-000000?style=flat-square" alt="Next.js" />
  <img src="https://img.shields.io/badge/License-MIT-2BA640?style=flat-square" alt="License" />
</p>

---

## Overview

**WebSentry** is an automated web security testing platform designed for non-destructive dynamic application security testing (DAST). By entering a target domain or URL, WebSentry automatically runs **20 modular security checks** organized **category-wise** across the 4 foundational pillars of web security.

Assessments provide:
- Real-time streaming pipeline progress
- Sanitized technical evidence (passwords, tokens, and cookies automatically redacted)
- Concrete remediation guidance with CWE / OWASP references
- Triage status tracking (`Open`, `Reviewed`, `False Positive`, `Risk Accepted`, `Resolved`)
- Downloadable, self-contained executive audit reports

---

## The 4 Vulnerability Categories & 20 Security Controls

### Category 1: Critical Vulnerabilities (High Priority)
*Severe flaws that can lead to full system compromise, data theft, or significant operational impact.*

1. **SQL Injection (SQLi)** (`sec-sqli-01`): Detects input fields and parameters susceptible to SQL syntax manipulation and database error leaks.
2. **Cross-Site Scripting (XSS)** (`sec-xss-01`): Audits reflected context injection resilience, script tag sanitization, and output escaping.
3. **Session Management Flaws** (`sec-session-01`): Validates cookie flags (`HttpOnly`, `Secure`, `SameSite`), token entropy, and session termination.
4. **Weak Password Policy** (`sec-pwd-policy-01`): Evaluates authentication inputs, registration interfaces, and password complexity/min-length enforcement.
5. **Insecure Direct Object References (IDOR)** (`sec-idor-01`): Detects sequential or predictable numerical object identifiers in query parameters.
6. **Insecure Data Transmission** (`sec-data-trans-01`): Audits HTTPS enforcement, cleartext HTTP submission forms, and mixed-content elements.
7. **Insecure Data Storage** (`sec-data-storage-01`): Scans for exposed database dumps (`.sql`, `.db`), unencrypted storage, and sensitive credentials.
8. **Sensitive File Exposure** (`sec-files-01`): Checks for exposed `.env` secrets, `.git/HEAD` repositories, and configuration manifests.

### Category 2: Common & Dangerous Vulnerabilities
*Prevalent exploitable operational defects and access control weaknesses.*

9. **Default or Weak Credentials** (`sec-default-creds-01`): Tests for unconfigured vendor default passwords and weak initial setups on common administrative endpoints.
10. **Verbose Error Messages** (`sec-verbose-err-01`): Provokes error conditions to verify if database backtraces, framework internals, or line numbers leak.
11. **Directory Listing & Browsing** (`sec-dir-listing-01`): Tests parent and child directories for enabled web server directory indexing.
12. **Unprotected Administrative Functions** (`sec-unprotected-admin-01`): Probes standard management consoles (`/admin`, `/wp-admin`, `/dashboard`, `/manager`) for missing authorization.
13. **Cross-Site Request Forgery (CSRF)** (`sec-csrf-01`): Verifies presence of anti-CSRF tokens and `SameSite` cookie defenses on state-changing forms.
14. **Vulnerable Dependencies** (`sec-vuln-deps-01`): Fingerprints loaded frontend JavaScript libraries (jQuery, React, Vue, Bootstrap) for known CVEs.
15. **CORS Configuration Flaws** (`sec-cors-01`): Tests cross-origin headers against wildcard `*` with `Access-Control-Allow-Credentials: true` and origin reflection.

### Category 3: Best Practices & Policy Checks
*Proactive defensive hardening, baseline headers, and cryptographic hygiene.*

16. **Missing Security Headers** (`sec-headers-01`): Validates `HSTS`, `CSP`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy`.
17. **SSL / TLS Health Check** (`sec-tls-01`): Verifies certificate validity, cipher suites, expiration dates, and protocol version enforcement.
18. **Clickjacking Protection** (`sec-clickjack-01`): Evaluates `X-Frame-Options` and CSP `frame-ancestors` to prevent UI redress attacks.

### Category 4: Information Gathering & Fingerprinting
*Reconnaissance surfaces and technical metadata disclosures.*

19. **Technology Fingerprinting** (`sec-tech-01`): Identifies web server software, backend languages, CDN providers, and frontend runtime frameworks.
20. **Information Disclosure** (`sec-info-disc-01`): Analyzes HTML comments, internal IP disclosures, build metadata, and debug headers.

---

## Design System: Red Broadcast

WebSentry is built upon the **Red Broadcast** design system:
- **Primary Color:** Broadcast Red (`#FF0000`) for primary CTAs, active scan pulses, and critical indicators.
- **Secondary Accent:** Link Blue (`#065FD4`) for hyperlinks and interactive badges.
- **Surfaces:** Clean `#FFFFFF` backgrounds with `#F2F2F2` containers and subtle `#E5E5E5` borders.
- **Typography:** Google Fonts **Roboto** for crisp UI copy and **Roboto Mono** for technical code and sanitized evidence.
- **Micro-Interactions:** Pill buttons (`rounded-full`), category chips, and live animated pipeline tickers.

---

## Project Architecture

```
websentry/
├── apps/
│   └── web/                           # Next.js 15+ App Router, TypeScript, Tailwind CSS
│       ├── app/                       # Routes: /, /scan/new, /scans, /scans/[id], /findings/[id]
│       ├── components/                # WebSentryLogo, StatusBadge, SeverityBadge, CheckItem
│       ├── lib/                       # Prisma client, URL validator, Scanner API client
│       ├── prisma/                    # Schema & migrations (SQLite for dev, PostgreSQL for prod)
│       └── public/                    # logo.svg, favicon.svg
│
├── services/
│   └── scanner/                       # Python 3.12+ FastAPI Scanner Service
│       ├── app/
│       │   ├── core/                  # Safe HTTP client, SSRF guard, engine
│       │   ├── checks/                # 20 modular security check modules
│       │   └── api/                   # Scanner API routes (/scan/start, /scan/{id}/status)
│       └── tests/                     # Pytest test suite
│
├── docker-compose.yml                 # Production multi-container orchestration
├── .env.example                       # Environment configuration template
└── README.md
```

---

## Quickstart (Running Locally)

### Prerequisites
- **Node.js** 18+ (tested on Node v20/v22)
- **Python** 3.11+ (tested on Python 3.12+)

### 1. Launch the Python Scanner Service
```bash
cd services/scanner

# Create and activate virtual environment
python -m venv .venv

# On Windows:
.\.venv\Scripts\activate
# On Linux/macOS:
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Run FastAPI scanner daemon on port 8000
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```
Verify the scanner is healthy: `http://127.0.0.1:8000/health` (returns `registered_checks: 20`).

### 2. Launch the Next.js Web Frontend
In a separate terminal:
```bash
cd apps/web

# Install dependencies
npm install

# Initialize local database
npx prisma db push

# Start Next.js development server on port 3000
npm run dev
```

Open [http://localhost:3000](http://localhost:3000) in your browser.

---

## Running with Docker Compose

To spin up the complete containerized stack (FastAPI Scanner, Next.js Web, and PostgreSQL):

```bash
# Copy example environment variables
cp .env.example .env

# Build and start all services
docker compose up --build
```

Services will be accessible at:
- **Web Platform:** [http://localhost:3000](http://localhost:3000)
- **Scanner Engine Health:** [http://localhost:8000/health](http://localhost:8000/health)

---

## REST API Reference

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/scans` | Initiates an assessment for a target URL |
| `GET` | `/api/scans` | Lists recent security assessments and metrics |
| `GET` | `/api/scans/{id}` | Retrieves live scan progress and check statuses |
| `GET` | `/api/scans/{id}/results` | Retrieves categorized assessment results and check records |
| `GET` | `/api/scans/{id}/findings` | Lists findings with category, severity, and status filters |
| `GET` | `/api/findings/{id}` | Retrieves detailed finding data, sanitized evidence, and remediation |
| `POST` | `/api/findings/{id}/status` | Updates finding triage status (`OPEN`, `REVIEWED`, `RESOLVED`, etc.) |
| `GET` | `/api/scans/{id}/report` | Generates self-contained HTML assessment report |

---

## Security & Responsible Disclosure

> **Important**: WebSentry is built strictly for authorized testing against systems you own or have explicit authorization to assess. WebSentry executes non-destructive baseline checks. Organizations should supplement automated scans with source code review and manual penetration testing.
