import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

export async function GET(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await params;
    const { searchParams } = new URL(req.url);
    const download = searchParams.get("download") === "true";

    const scan = await prisma.scan.findUnique({
      where: { id },
      include: {
        target: true,
        checkResults: {
          orderBy: { createdAt: "asc" },
        },
        findings: {
          orderBy: [
            { severity: "desc" },
            { createdAt: "asc" },
          ],
        },
      },
    });

    if (!scan) {
      return NextResponse.json({ error: "Scan not found." }, { status: 404 });
    }

    const severityCounts = {
      CRITICAL: scan.findings.filter((f) => f.severity === "CRITICAL").length,
      HIGH: scan.findings.filter((f) => f.severity === "HIGH").length,
      MEDIUM: scan.findings.filter((f) => f.severity === "MEDIUM").length,
      LOW: scan.findings.filter((f) => f.severity === "LOW").length,
      INFORMATIONAL: scan.findings.filter((f) => f.severity === "INFORMATIONAL").length,
    };

    const passedChecks = scan.checkResults.filter((c) => c.status === "PASS").length;
    const failedChecks = scan.checkResults.filter((c) => c.status === "FAIL").length;
    const warningChecks = scan.checkResults.filter((c) => c.status === "WARNING").length;

    const scanDate = scan.completedAt
      ? new Date(scan.completedAt).toUTCString()
      : new Date(scan.createdAt).toUTCString();

    const CATEGORIES = [
      { id: "cat-1", name: "Category 1: Critical Vulnerabilities (High Priority)", label: "Category 1: Critical Vulnerabilities", desc: "SQLi, XSS, Session Management, Weak Passwords, IDOR, Data In Transit/Rest, Sensitive Files" },
      { id: "cat-2", name: "Category 2: Common & Dangerous Vulnerabilities", label: "Category 2: Common & Dangerous", desc: "Default Creds, Verbose Errors, Directory Listing, Unprotected Admin, CSRF, Vuln Dependencies, CORS" },
      { id: "cat-3", name: "Category 3: Best Practices & Policy Checks", label: "Category 3: Best Practices & Policy", desc: "HSTS, CSP, X-Frame-Options, X-Content-Type-Options, SSL/TLS Health, Clickjacking" },
      { id: "cat-4", name: "Category 4: Information Gathering & Fingerprinting", label: "Category 4: Information Gathering", desc: "Server, Framework & Runtime Fingerprinting, Sensitive Information Leakage" },
    ];

    const categoryStats = CATEGORIES.map((cat) => {
      const checks = scan.checkResults.filter((c) => c.category === cat.name);
      const findings = scan.findings.filter((f) => f.category === cat.name);
      return {
        ...cat,
        checks,
        findings,
        passed: checks.filter((c) => c.status === "PASS").length,
        failed: checks.filter((c) => c.status === "FAIL").length,
        warnings: checks.filter((c) => c.status === "WARNING").length,
      };
    });

    const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>WebSentry Security Assessment Dossier - ${scan.target.hostname}</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Roboto:wght@400;500;700&family=Roboto+Mono:wght@400;500&display=swap" rel="stylesheet">
  <style>
    :root {
      --primary: #FF0000;
      --primary-dark: #CC0000;
      --slate-900: #0F0F0F;
      --slate-800: #202020;
      --slate-100: #F2F2F2;
      --slate-50: #FAFAFA;
      --border: #E5E5E5;
      --text: #0F0F0F;
      --text-muted: #606060;
      --emerald: #2BA640;
      --rose: #FF0000;
      --amber: #FB8C00;
      --sky: #065FD4;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: 'Roboto', -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
      color: var(--text);
      background-color: var(--slate-50);
      line-height: 1.6;
      padding: 40px 20px;
    }
    .container { max-width: 950px; margin: 0 auto; }
    .header {
      background: #FFFFFF;
      border: 1px solid var(--border);
      border-radius: 12px;
      box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
      padding: 32px;
      margin-bottom: 24px;
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
    }
    .brand { font-size: 24px; font-weight: 700; letter-spacing: -0.5px; color: var(--slate-900); }
    .brand span { color: var(--primary); }
    .report-title { font-size: 16px; font-weight: 500; margin-top: 4px; color: var(--text-muted); }
    .meta-box {
      background: #FFFFFF;
      border: 1px solid var(--border);
      border-radius: 12px;
      box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
      padding: 24px 32px;
      margin-bottom: 24px;
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 16px;
    }
    .meta-item { display: flex; flex-direction: column; }
    .meta-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; font-weight: 700; color: var(--text-muted); }
    .meta-val { font-size: 14px; font-weight: 500; color: var(--slate-900); margin-top: 2px; }
    .metrics-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
      gap: 16px;
      margin-bottom: 24px;
    }
    .metric-card {
      background: #FFFFFF;
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px;
      text-align: center;
      box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
    }
    .metric-num { font-size: 30px; font-weight: 700; line-height: 1; margin-top: 4px; }
    .metric-label { font-size: 11px; font-weight: 700; text-transform: uppercase; color: var(--text-muted); }
    
    .cat-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 16px;
      margin-bottom: 24px;
    }
    .cat-card {
      background: #FFFFFF;
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
      box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
    }
    .cat-card-title { font-size: 12px; font-weight: 700; color: var(--slate-900); margin-bottom: 6px; }
    .cat-card-stats { display: flex; gap: 8px; font-size: 11px; font-weight: 600; margin-top: 8px; }

    .category-section {
      background: #FFFFFF;
      border: 1px solid var(--border);
      border-radius: 12px;
      margin-bottom: 24px;
      overflow: hidden;
      box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
    }
    .category-header {
      background: #F8F8F8;
      border-bottom: 1px solid var(--border);
      padding: 14px 20px;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .category-header-title {
      font-size: 14px;
      font-weight: 700;
      color: var(--slate-900);
    }
    .category-header-desc {
      font-size: 11px;
      color: var(--text-muted);
      margin-top: 2px;
    }

    .table {
      width: 100%;
      background: #FFFFFF;
      border-collapse: separate;
      border-spacing: 0;
    }
    .table th {
      background: var(--slate-900);
      color: #FFFFFF;
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      padding: 10px 16px;
      text-align: left;
    }
    .table td {
      padding: 11px 16px;
      border-bottom: 1px solid var(--border);
      font-size: 13px;
    }
    .table tr:last-child td { border-bottom: none; }
    .badge {
      display: inline-block;
      padding: 3px 10px;
      border-radius: 9999px;
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
    }
    .badge-pass { background: rgba(43, 166, 64, 0.12); color: #2BA640; border: 1px solid rgba(43, 166, 64, 0.25); }
    .badge-fail { background: rgba(255, 0, 0, 0.12); color: #FF0000; border: 1px solid rgba(255, 0, 0, 0.25); }
    .badge-warn { background: rgba(251, 140, 0, 0.12); color: #FB8C00; border: 1px solid rgba(251, 140, 0, 0.25); }
    .badge-info { background: rgba(6, 95, 212, 0.12); color: #065FD4; border: 1px solid rgba(6, 95, 212, 0.25); }
    .finding-card {
      background: #FFFFFF;
      border: 1px solid var(--border);
      border-radius: 12px;
      box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
      padding: 24px;
      margin-bottom: 16px;
    }
    .finding-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 12px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 12px;
    }
    .finding-title { font-size: 16px; font-weight: 700; color: var(--slate-900); }
    .finding-meta { font-size: 11px; color: var(--text-muted); margin-bottom: 12px; }
    .finding-section { margin-bottom: 12px; font-size: 13px; }
    .finding-section strong { display: block; font-size: 11px; text-transform: uppercase; color: var(--text-muted); margin-bottom: 2px; }
    pre {
      background: #F9F9F9;
      color: #0F0F0F;
      border: 1px solid var(--border);
      padding: 12px;
      border-radius: 8px;
      font-size: 12px;
      font-family: 'Roboto Mono', ui-monospace, Menlo, Consolas, monospace;
      overflow-x: auto;
      white-space: pre-wrap;
      margin-top: 4px;
    }
    .disclaimer {
      background: #FFFFFF;
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 24px;
      font-size: 12px;
      color: var(--text-muted);
      line-height: 1.6;
      border-left: 4px solid var(--primary);
    }
    .section-title {
      font-size: 16px;
      font-weight: 700;
      color: var(--slate-900);
      margin: 28px 0 12px;
    }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div style="display: flex; align-items: center; gap: 16px;">
        <svg width="44" height="44" viewBox="0 0 100 100" fill="none" xmlns="http://www.w3.org/2000/svg" style="flex-shrink: 0;">
          <path d="M 22 38 A 34 34 0 0 1 78 38" stroke="#FF0000" stroke-width="4.5" stroke-linecap="round" fill="none" />
          <path d="M 31 38 A 22 22 0 0 1 69 38" stroke="#FF0000" stroke-width="4.5" stroke-linecap="round" fill="none" />
          <path d="M 40 38 A 11 11 0 0 1 60 38" stroke="#FF0000" stroke-width="4" stroke-linecap="round" fill="none" />
          <path d="M 50 34 L 75 42 C 75 66 50 86 50 86 C 50 86 25 66 25 42 Z" fill="#0F0F0F" stroke="#0F0F0F" stroke-width="2" stroke-linejoin="round" />
          <path d="M 50 38 L 71 45 C 71 64 50 80 50 80 C 50 80 29 64 29 45 Z" fill="#1A1A1A" />
          <path d="M 50 38 V 80" stroke="#0F0F0F" stroke-width="2.5" stroke-linecap="round" />
          <path d="M 35 50 L 44 68 L 50 58 L 56 68 L 65 50" stroke="#FF0000" stroke-width="4" stroke-linecap="round" stroke-linejoin="round" fill="none" />
          <circle cx="50" cy="22" r="2.5" fill="#FF0000" />
        </svg>
        <div>
          <div class="brand">Web<span>Sentry</span></div>
          <div class="report-title">Automated Web Security Assessment Dossier</div>
        </div>
      </div>
      <div style="text-align: right;">
        <span class="badge badge-info">Status: ${scan.status}</span>
        <div style="font-size: 11px; color: var(--text-muted); margin-top: 6px;">ID: ${scan.id.slice(0, 12)}...</div>
      </div>
    </div>

    <div class="meta-box">
      <div class="meta-item">
        <span class="meta-label">Target Host</span>
        <span class="meta-val">${scan.target.hostname}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Target URL</span>
        <span class="meta-val">${scan.target.normalizedUrl}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Assessment Date</span>
        <span class="meta-val">${scanDate}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Environment</span>
        <span class="meta-val">${scan.environment}</span>
      </div>
    </div>

    <div class="metrics-grid">
      <div class="metric-card">
        <div class="metric-label">Total Checks</div>
        <div class="metric-num" style="color: var(--slate-900);">${scan.checkResults.length}</div>
      </div>
      <div class="metric-card">
        <div class="metric-label">Checks Passed</div>
        <div class="metric-num" style="color: var(--emerald);">${passedChecks}</div>
      </div>
      <div class="metric-card">
        <div class="metric-label">Checks Failed</div>
        <div class="metric-num" style="color: var(--rose);">${failedChecks}</div>
      </div>
      <div class="metric-card">
        <div class="metric-label">Warnings</div>
        <div class="metric-num" style="color: var(--amber);">${warningChecks}</div>
      </div>
      <div class="metric-card">
        <div class="metric-label">Total Findings</div>
        <div class="metric-num" style="color: var(--primary);">${scan.findings.length}</div>
      </div>
    </div>

    <div class="section-title">Category-Wise Overview (4 Categories)</div>
    <div class="cat-grid">
      ${categoryStats
        .map(
          (cs) => `
        <div class="cat-card">
          <div class="cat-card-title">${cs.label}</div>
          <div style="font-size: 11px; color: var(--text-muted); min-height: 32px;">${cs.desc}</div>
          <div class="cat-card-stats">
            <span style="color: var(--emerald);">${cs.passed} Pass</span> •
            <span style="color: var(--rose);">${cs.failed} Fail</span> •
            <span style="color: var(--amber);">${cs.warnings} Warn</span>
          </div>
          <div style="font-size: 11px; font-weight: 700; color: var(--slate-900); margin-top: 6px;">
            ${cs.findings.length} Finding${cs.findings.length === 1 ? "" : "s"}
          </div>
        </div>`
        )
        .join("")}
    </div>

    <div class="section-title">Category-Wise Security Check Results (${scan.checkResults.length} Checks)</div>
    ${categoryStats
      .map(
        (cs) => `
      <div class="category-section">
        <div class="category-header">
          <div>
            <div class="category-header-title">${cs.name}</div>
            <div class="category-header-desc">${cs.checks.length} Checks Evaluated</div>
          </div>
          <div>
            <span class="badge badge-pass">${cs.passed} Pass</span>
            ${cs.failed > 0 ? `<span class="badge badge-fail">${cs.failed} Fail</span>` : ""}
            ${cs.warnings > 0 ? `<span class="badge badge-warn">${cs.warnings} Warn</span>` : ""}
          </div>
        </div>
        <table class="table">
          <thead>
            <tr>
              <th style="width: 130px;">Check ID</th>
              <th>Check Name</th>
              <th style="width: 100px;">Status</th>
              <th style="width: 110px;">Execution Time</th>
            </tr>
          </thead>
          <tbody>
            ${
              cs.checks.length === 0
                ? `<tr><td colspan="4" style="text-align: center; color: var(--text-muted); padding: 16px;">No check records in this category.</td></tr>`
                : cs.checks
                    .map(
                      (cr) => `
              <tr>
                <td><strong>${cr.checkId}</strong></td>
                <td>${cr.checkName}</td>
                <td>
                  <span class="badge ${cr.status === "PASS" ? "badge-pass" : cr.status === "FAIL" ? "badge-fail" : "badge-warn"}">
                    ${cr.status}
                  </span>
                </td>
                <td>${cr.executionTimeMs}ms</td>
              </tr>`
                    )
                    .join("")
            }
          </tbody>
        </table>
      </div>`
      )
      .join("")}

    <div class="section-title">Detailed Vulnerability Findings (${scan.findings.length})</div>
    ${
      scan.findings.length === 0
        ? `<div style="padding: 24px; text-align: center; border: 1px solid var(--border); background: #FFFFFF; border-radius: 16px; font-weight: 600; color: var(--emerald);">
            Zero security deficiencies or configuration exposures detected across all 4 categories.
           </div>`
        : categoryStats
            .filter((cs) => cs.findings.length > 0)
            .map(
              (cs) => `
        <div style="margin-bottom: 24px;">
          <div style="font-size: 13px; font-weight: 700; color: var(--slate-900); padding: 8px 0; border-bottom: 2px solid var(--slate-900); margin-bottom: 12px; display: flex; justify-content: space-between;">
            <span>${cs.name}</span>
            <span>${cs.findings.length} Finding${cs.findings.length === 1 ? "" : "s"}</span>
          </div>
          ${cs.findings
            .map(
              (f, idx) => `
          <div class="finding-card">
            <div class="finding-header">
              <div class="finding-title">${idx + 1}. ${f.title}</div>
              <span class="badge ${
                f.severity === "CRITICAL" || f.severity === "HIGH"
                  ? "badge-fail"
                  : f.severity === "MEDIUM"
                  ? "badge-warn"
                  : "badge-info"
              }">
                ${f.severity}
              </span>
            </div>
            <div class="finding-meta">
              Category: ${f.category} | Confidence: ${f.confidence} | Status: ${f.status} | Target: ${f.affectedUrl}
            </div>
            <div class="finding-section">
              <strong>Observation Description</strong>
              <p>${f.description}</p>
            </div>
            <div class="finding-section">
              <strong>Security Impact</strong>
              <p>${f.impact}</p>
            </div>
            <div class="finding-section">
              <strong>Sanitized Technical Evidence</strong>
              <pre>${f.evidence.replace(/</g, "&lt;").replace(/>/g, "&gt;")}</pre>
            </div>
            <div class="finding-section">
              <strong style="color: var(--emerald);">Remediation Guidance</strong>
              <p>${f.remediation}</p>
            </div>
          </div>`
            )
            .join("")}
        </div>`
            )
            .join("")
    }

    <div class="disclaimer">
      <strong style="display: block; margin-bottom: 4px; color: var(--slate-900);">Methodology & Responsible Testing Notice</strong>
      <p>
        This automated security assessment evaluated the target host against 20 comprehensive security controls across 4 vulnerability categories: Critical Vulnerabilities, Common & Dangerous Vulnerabilities, Best Practices & Policy Checks, and Information Gathering & Fingerprinting. Automated testing cannot guarantee the absence of all vulnerabilities. WebSentry automated assessments provide non-destructive defensive baseline checks and exposure indicators. Organizations should supplement automated scanning with regular manual penetration testing, source code review, and comprehensive threat modeling. All evidence in this report has been sanitized to prevent credentials or sensitive tokens from being retained.
      </p>
    </div>
  </div>
</body>
</html>`;

    if (download) {
      return new NextResponse(html, {
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Disposition": `attachment; filename="websentry-dossier-${scan.target.hostname}-${scan.id.slice(0, 8)}.html"`,
        },
      });
    }

    return new NextResponse(html, {
      headers: {
        "Content-Type": "text/html; charset=utf-8",
      },
    });
  } catch (error: any) {
    console.error("Error generating report:", error);
    return NextResponse.json({ error: "Failed to generate report." }, { status: 500 });
  }
}
