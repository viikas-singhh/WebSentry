"use client";

import React, { useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import {
  Shield,
  ArrowRight,
  Lock,
  FileCheck,
  Cookie,
  Globe,
  Layers,
  FolderOpen,
  FileCode,
  Archive,
  Cpu,
  Info,
  AlertTriangle,
  Search,
  Radio,
  Database,
  Code2,
  KeyRound,
  Network,
  Terminal,
  ShieldAlert,
  FileWarning,
  CheckCircle2,
} from "lucide-react";
import { WebSentryLogo } from "@/components/WebSentryLogo";

export default function LandingPage() {
  const router = useRouter();
  const [targetUrl, setTargetUrl] = useState("");
  const [error, setError] = useState<string | null>(null);

  const handleQuickStart = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    const trimmed = targetUrl.trim();
    if (!trimmed) {
      setError("Enter a target URL or domain to begin.");
      return;
    }

    router.push(`/scan/new?target=${encodeURIComponent(trimmed)}`);
  };

  const handlePresetSelect = (url: string) => {
    setTargetUrl(url);
    setError(null);
  };

  const categoryGroups = [
    {
      number: "01",
      name: "Category 1: Critical Vulnerabilities",
      tag: "High Priority",
      badgeColor: "border-[#FF0000]/30 bg-[#FF0000]/10 text-[#FF0000]",
      desc: "Severe flaws leading to full system compromise, unauthorized data access, credential theft, or sensitive asset leaks.",
      checkCount: "8 Checks",
      checks: [
        {
          code: "SEC-SQLI-01",
          name: "SQL Injection (SQLi)",
          icon: Database,
          method: "Active Probe",
          desc: "Tests input fields and parameters for SQL syntax manipulation and database error anomalies.",
        },
        {
          code: "SEC-XSS-01",
          name: "Cross-Site Scripting (XSS)",
          icon: Code2,
          method: "Reflected Payload",
          desc: "Checks for unencoded script and HTML payload reflection in responses.",
        },
        {
          code: "SEC-COK-01",
          name: "Session Management Flaws",
          icon: Cookie,
          method: "Cookie Audit",
          desc: "Audits session tokens for Secure, HttpOnly, SameSite attributes, and entropy.",
        },
        {
          code: "SEC-PWD-01",
          name: "Weak Password Policy",
          icon: KeyRound,
          method: "Form Policy Check",
          desc: "Evaluates credential forms for minimum length and complexity enforcement.",
        },
        {
          code: "SEC-IDOR-01",
          name: "Insecure Direct Object References (IDOR)",
          icon: Network,
          method: "Parameter Analysis",
          desc: "Probes sequential or predictable numerical object IDs in URLs and parameters.",
        },
        {
          code: "SEC-TRANS-01",
          name: "Insecure Data Transmission",
          icon: Lock,
          method: "Protocol Audit",
          desc: "Verifies HTTPS enforcement and checks for cleartext HTTP submission forms.",
        },
        {
          code: "SEC-STORE-01",
          name: "Insecure Data Storage",
          icon: Archive,
          method: "Storage Audit",
          desc: "Probes for exposed database dumps (.sql, .db), unencrypted files, and credential backups.",
        },
        {
          code: "SEC-SENS-01",
          name: "Sensitive File Exposure",
          icon: FileCode,
          method: "Path Recon",
          desc: "Checks for exposed .env secrets, .git/HEAD repositories, and configuration manifests.",
        },
      ],
    },
    {
      number: "02",
      name: "Category 2: Common & Dangerous Vulnerabilities",
      tag: "High Risk",
      badgeColor: "border-[#FB8C00]/30 bg-[#FB8C00]/10 text-[#FB8C00]",
      desc: "Prevalent exploitable operational defects including missing access barriers, CSRF, insecure CORS, and outdated components.",
      checkCount: "7 Checks",
      checks: [
        {
          code: "SEC-CRED-01",
          name: "Default or Weak Credentials",
          icon: ShieldAlert,
          method: "Portal Verification",
          desc: "Identifies exposed management portals, database consoles, and default vendor credentials.",
        },
        {
          code: "SEC-ERR-01",
          name: "Verbose Error Messages",
          icon: Terminal,
          method: "Fault Injection",
          desc: "Provokes invalid paths and types to verify if detailed stack traces or internal errors leak.",
        },
        {
          code: "SEC-DIR-01",
          name: "Directory Listing & Browsing",
          icon: FolderOpen,
          method: "Index Inspection",
          desc: "Tests parent directories, assets, and uploads for enabled web server directory indexing.",
        },
        {
          code: "SEC-ADMIN-01",
          name: "Unprotected Administrative Functions",
          icon: Shield,
          method: "Privilege Probe",
          desc: "Tests common administrative interfaces (/admin, /dashboard, /manager) for access controls.",
        },
        {
          code: "SEC-CSRF-01",
          name: "Cross-Site Request Forgery (CSRF)",
          icon: FileWarning,
          method: "Token Verification",
          desc: "Verifies state-changing HTML forms for valid anti-CSRF token protection and SameSite cookie flags.",
        },
        {
          code: "SEC-DEPS-01",
          name: "Vulnerable Dependencies",
          icon: Cpu,
          method: "Asset Fingerprint",
          desc: "Fingerprints loaded frontend JavaScript libraries (jQuery, React, Vue, Bootstrap) for known CVEs.",
        },
        {
          code: "SEC-CORS-01",
          name: "CORS Configuration",
          icon: Globe,
          method: "Preflight Analysis",
          desc: "Validates Cross-Origin Resource Sharing policy against wildcard origins with credentials.",
        },
      ],
    },
    {
      number: "03",
      name: "Category 3: Best Practices & Policy Checks",
      tag: "Hardening",
      badgeColor: "border-[#065FD4]/30 bg-[#065FD4]/10 text-[#065FD4]",
      desc: "Fundamental defensive controls, mandatory security headers, and cryptographic hygiene preventing attack escalation.",
      checkCount: "3 Checks",
      checks: [
        {
          code: "SEC-HDR-01",
          name: "Missing Security Headers",
          icon: FileCheck,
          method: "Header Baseline",
          desc: "Evaluates HSTS, CSP, X-Frame-Options, X-Content-Type-Options, and Referrer-Policy headers.",
        },
        {
          code: "SEC-TLS-01",
          name: "SSL / TLS Health Check",
          icon: Lock,
          method: "Cryptographic Audit",
          desc: "Verifies TLS certificate validity, expiration dates, modern cipher suites, and protocol version.",
        },
        {
          code: "SEC-CLICK-01",
          name: "Clickjacking Protection",
          icon: Layers,
          method: "Frame Redress Check",
          desc: "Verifies X-Frame-Options and CSP frame-ancestors directives to prevent UI redress attacks.",
        },
      ],
    },
    {
      number: "04",
      name: "Category 4: Information Gathering & Fingerprinting",
      tag: "Recon",
      badgeColor: "border-[#606060]/30 bg-[#F2F2F2] text-[#606060]",
      desc: "Reconnaissance identifying technology stacks, runtime frameworks, server versions, and attack surface disclosure.",
      checkCount: "2 Checks",
      checks: [
        {
          code: "SEC-TECH-01",
          name: "Technology Fingerprinting",
          icon: Cpu,
          method: "Stack Recon",
          desc: "Identifies web server software, backend languages, CDN providers, and frontend runtime frameworks.",
        },
        {
          code: "SEC-INFO-01",
          name: "Information Disclosure",
          icon: Info,
          method: "Metadata Analysis",
          desc: "Scans HTML source for internal IP addresses, sensitive developer comments, and exposed debug headers.",
        },
      ],
    },
  ];

  return (
    <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-10 sm:py-16 space-y-16">
      {/* ── Hero Section ────────────────────────────── */}
      <section className="space-y-6">
        <div className="flex flex-wrap items-center gap-3">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-[#FF0000]/10 border border-[#FF0000]/25 text-[#FF0000] text-xs font-bold tracking-wide">
            <span className="w-2 h-2 rounded-full bg-[#FF0000] animate-ping" />
            <Radio className="w-3.5 h-3.5" />
            <span>FULL-SPECTRUM VULNERABILITY INTELLIGENCE</span>
          </div>

          <div className="hidden sm:inline-flex items-center gap-2 px-3 py-1 rounded-full bg-[#F2F2F2] border border-[#E5E5E5] text-xs font-semibold text-[#0F0F0F]">
            <WebSentryLogo size={16} />
            <span>WebSentry v1.2.0</span>
          </div>
        </div>

        <div className="space-y-3 max-w-3xl">
          <h1 className="text-3xl sm:text-5xl font-bold tracking-tight text-[#0F0F0F] leading-[1.15]">
            Automated Web Security &amp; Vulnerability Platform
          </h1>
          <p className="text-base sm:text-lg text-[#606060] leading-relaxed">
            Execute 20 comprehensive defensive security controls organized into 4 standardized vulnerability categories. Non-destructive, instant execution with compliance-grade vulnerability dossiers.
          </p>
        </div>

        {/* URL Input Bar */}
        <div className="space-y-3 max-w-2xl">
          <form
            onSubmit={handleQuickStart}
            className="flex flex-col sm:flex-row shadow-[0_2px_8px_rgba(0,0,0,0.06)] rounded-2xl sm:rounded-full overflow-hidden border border-[#E5E5E5] focus-within:border-[#0F0F0F] focus-within:ring-2 focus-within:ring-[#0F0F0F]/10 transition-all bg-white p-1"
          >
            <div className="relative flex-1 flex items-center pl-3">
              <Search className="w-4 h-4 text-[#909090] mr-2.5 flex-shrink-0" />
              <input
                type="text"
                id="landing-url-input"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                placeholder="Enter target URL or hostname (e.g. https://example.com)"
                className="w-full py-2.5 bg-transparent text-[#0F0F0F] placeholder-[#909090] text-sm focus:outline-none font-mono"
                autoFocus
              />
            </div>
            <button
              type="submit"
              id="landing-start-scan-btn"
              className="btn-broadcast h-11 rounded-xl sm:rounded-full px-6 text-sm font-semibold flex items-center justify-center gap-2 flex-shrink-0 shadow-sm"
            >
              <span>Scan Target</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </form>

          {/* Preset Example Targets */}
          <div className="flex flex-wrap items-center gap-2 pt-1 text-xs text-[#606060]">
            <span className="font-semibold text-[#0F0F0F]">Quick presets:</span>
            <button
              type="button"
              onClick={() => handlePresetSelect("https://example.com")}
              className="px-2.5 py-1 rounded-full bg-[#F2F2F2] hover:bg-[#E5E5E5] text-[#0F0F0F] transition-colors border border-[#E5E5E5] font-mono text-[11px]"
            >
              example.com
            </button>
            <button
              type="button"
              onClick={() => handlePresetSelect("https://httpbin.org")}
              className="px-2.5 py-1 rounded-full bg-[#F2F2F2] hover:bg-[#E5E5E5] text-[#0F0F0F] transition-colors border border-[#E5E5E5] font-mono text-[11px]"
            >
              httpbin.org
            </button>
            <button
              type="button"
              onClick={() => handlePresetSelect("https://owasp.org")}
              className="px-2.5 py-1 rounded-full bg-[#F2F2F2] hover:bg-[#E5E5E5] text-[#0F0F0F] transition-colors border border-[#E5E5E5] font-mono text-[11px]"
            >
              owasp.org
            </button>
          </div>
        </div>

        {error && (
          <div className="flex items-center gap-2 text-xs text-[#FF0000] bg-[#FF0000]/10 border border-[#FF0000]/20 rounded-xl px-4 py-2.5 max-w-2xl">
            <AlertTriangle className="w-4 h-4 flex-shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {/* Key Metrics / Highlights */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-4 border-t border-[#EEEEEE]">
          <div className="bg-[#FAFAFA] border border-[#E5E5E5] rounded-xl p-3.5">
            <div className="text-2xl font-bold text-[#0F0F0F]">20</div>
            <div className="text-xs font-semibold text-[#606060] uppercase tracking-wide">Security Checks</div>
          </div>
          <div className="bg-[#FAFAFA] border border-[#E5E5E5] rounded-xl p-3.5">
            <div className="text-2xl font-bold text-[#FF0000]">4</div>
            <div className="text-xs font-semibold text-[#606060] uppercase tracking-wide">Categories</div>
          </div>
          <div className="bg-[#FAFAFA] border border-[#E5E5E5] rounded-xl p-3.5">
            <div className="text-2xl font-bold text-[#2BA640]">100%</div>
            <div className="text-xs font-semibold text-[#606060] uppercase tracking-wide">Non-Destructive</div>
          </div>
          <div className="bg-[#FAFAFA] border border-[#E5E5E5] rounded-xl p-3.5">
            <div className="text-2xl font-bold text-[#065FD4]">&lt; 15s</div>
            <div className="text-xs font-semibold text-[#606060] uppercase tracking-wide">Median Scan Time</div>
          </div>
        </div>
      </section>

      {/* ── 4 Vulnerability Categories Grid ──────── */}
      <section className="space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 mb-1">
              <span className="w-2 h-2 rounded-full bg-[#FF0000]" />
              <span className="text-xs font-bold uppercase tracking-wider text-[#FF0000]">
                Defensive Architecture
              </span>
            </div>
            <h2 className="text-2xl sm:text-3xl font-bold text-[#0F0F0F] tracking-tight">
              4 Vulnerability Categories (20 Defensive Controls)
            </h2>
            <p className="text-sm text-[#606060] mt-1">
              Every assessment systematically evaluates all 20 security controls across these 4 defensive pillars.
            </p>
          </div>

          <Link
            href="/scan/new"
            className="btn-broadcast text-xs font-semibold px-5 h-9 flex items-center gap-1.5 shadow-sm self-start sm:self-auto"
          >
            <span>Launch Scan</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          {categoryGroups.map((cat) => (
            <div
              key={cat.number}
              className="bg-white border border-[#E5E5E5] rounded-2xl p-6 shadow-[0_1px_3px_rgba(0,0,0,0.04)] space-y-4 hover:border-[#0F0F0F]/30 transition-all"
            >
              {/* Card Header */}
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-mono font-bold text-[#909090] bg-[#F2F2F2] px-2 py-0.5 rounded">
                    {cat.number}
                  </span>
                  <span className={`text-xs font-bold uppercase tracking-wider px-2.5 py-0.5 rounded-full border ${cat.badgeColor}`}>
                    {cat.tag}
                  </span>
                </div>
                <span className="text-xs font-bold text-[#0F0F0F] bg-[#F2F2F2] px-3 py-0.5 rounded-full border border-[#E5E5E5]">
                  {cat.checkCount}
                </span>
              </div>

              {/* Title & Description */}
              <div>
                <h3 className="text-lg font-bold text-[#0F0F0F]">{cat.name}</h3>
                <p className="text-xs text-[#606060] leading-relaxed mt-1">{cat.desc}</p>
              </div>

              {/* Contained Checks Breakdown */}
              <div className="pt-2 border-t border-[#EEEEEE] space-y-2">
                <div className="text-[11px] font-bold uppercase tracking-wider text-[#909090]">
                  Evaluated Controls
                </div>
                <div className="space-y-1.5">
                  {cat.checks.map((check) => {
                    const IconComponent = check.icon;
                    return (
                      <div
                        key={check.code}
                        className="flex items-start gap-2.5 p-2 rounded-xl bg-[#F9F9F9] hover:bg-[#F2F2F2] transition-colors border border-transparent hover:border-[#E5E5E5]"
                      >
                        <div className="w-6 h-6 rounded-md bg-white border border-[#E5E5E5] flex items-center justify-center flex-shrink-0 text-[#0F0F0F] mt-0.5">
                          <IconComponent className="w-3.5 h-3.5" />
                        </div>
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-bold text-[#0F0F0F] truncate">
                              {check.name}
                            </span>
                            <span className="text-[10px] font-mono text-[#909090] flex-shrink-0">
                              {check.code}
                            </span>
                          </div>
                          <p className="text-[11px] text-[#606060] leading-tight line-clamp-1 mt-0.5">
                            {check.desc}
                          </p>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* ── Ready to Assess Banner ──────────────── */}
      <section className="bg-white border border-[#E5E5E5] rounded-2xl p-8 sm:p-10 shadow-[0_1px_3px_rgba(0,0,0,0.04)] flex flex-col sm:flex-row items-center justify-between gap-6">
        <div className="space-y-1.5 text-center sm:text-left">
          <h3 className="text-xl sm:text-2xl font-bold text-[#0F0F0F]">
            Ready to audit your web application?
          </h3>
          <p className="text-sm text-[#606060]">
            Fast, non-destructive evaluation across all 20 security controls with instant HTML audit reports.
          </p>
        </div>

        <Link
          href="/scan/new"
          className="btn-broadcast text-sm px-6 h-11 flex items-center gap-2 flex-shrink-0 shadow-sm"
        >
          <span>Start Assessment</span>
          <ArrowRight className="w-4 h-4" />
        </Link>
      </section>
    </div>
  );
}
