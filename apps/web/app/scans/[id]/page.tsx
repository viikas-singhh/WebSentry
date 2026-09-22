"use client";

import React, { useEffect, useState, use } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  ArrowRight,
  RefreshCw,
  AlertTriangle,
  Check,
  ExternalLink,
  Activity,
  Shield,
  Layers,
  Search,
} from "lucide-react";
import { StatusBadge } from "@/components/StatusBadge";
import { CheckItem } from "@/components/CheckItem";

interface CheckMeta {
  checkId: string;
  name: string;
  category: string;
}

const CATEGORY_DEFINITIONS = [
  {
    title: "Category 1: Critical Vulnerabilities (High Priority)",
    checks: [
      { checkId: "sec-sqli-01", name: "SQL Injection (SQLi)", category: "Category 1: Critical Vulnerabilities" },
      { checkId: "sec-xss-01", name: "Cross-Site Scripting (XSS)", category: "Category 1: Critical Vulnerabilities" },
      { checkId: "sec-cookie-01", name: "Session Management Flaws", category: "Category 1: Critical Vulnerabilities" },
      { checkId: "sec-pwd-policy-01", name: "Weak Password Policy", category: "Category 1: Critical Vulnerabilities" },
      { checkId: "sec-idor-01", name: "Insecure Direct Object References (IDOR)", category: "Category 1: Critical Vulnerabilities" },
      { checkId: "sec-data-trans-01", name: "Insecure Data Transmission", category: "Category 1: Critical Vulnerabilities" },
      { checkId: "sec-data-storage-01", name: "Insecure Data Storage", category: "Category 1: Critical Vulnerabilities" },
      { checkId: "sec-sensfile-01", name: "Sensitive File Exposure", category: "Category 1: Critical Vulnerabilities" },
    ],
  },
  {
    title: "Category 2: Common & Dangerous Vulnerabilities",
    checks: [
      { checkId: "sec-default-creds-01", name: "Default or Weak Credentials", category: "Category 2: Common & Dangerous Vulnerabilities" },
      { checkId: "sec-verbose-err-01", name: "Verbose Error Messages", category: "Category 2: Common & Dangerous Vulnerabilities" },
      { checkId: "sec-dirlist-01", name: "Directory Listing", category: "Category 2: Common & Dangerous Vulnerabilities" },
      { checkId: "sec-unprotected-admin-01", name: "Unprotected Administrative Functions", category: "Category 2: Common & Dangerous Vulnerabilities" },
      { checkId: "sec-csrf-01", name: "Cross-Site Request Forgery (CSRF)", category: "Category 2: Common & Dangerous Vulnerabilities" },
      { checkId: "sec-vuln-deps-01", name: "Using Components with Known Vulnerabilities", category: "Category 2: Common & Dangerous Vulnerabilities" },
      { checkId: "sec-cors-01", name: "CORS Configuration", category: "Category 2: Common & Dangerous Vulnerabilities" },
    ],
  },
  {
    title: "Category 3: Best Practices & Policy Checks",
    checks: [
      { checkId: "sec-headers-01", name: "Missing Security Headers", category: "Category 3: Best Practices & Policy Checks" },
      { checkId: "sec-tls-01", name: "SSL/TLS Health Check", category: "Category 3: Best Practices & Policy Checks" },
      { checkId: "sec-clickjack-01", name: "Clickjacking Protection", category: "Category 3: Best Practices & Policy Checks" },
    ],
  },
  {
    title: "Category 4: Information Gathering & Fingerprinting",
    checks: [
      { checkId: "sec-tech-01", name: "Technology Fingerprinting", category: "Category 4: Information Gathering & Fingerprinting" },
      { checkId: "sec-infodisc-01", name: "Information Disclosure", category: "Category 4: Information Gathering & Fingerprinting" },
    ],
  },
];

export default function ScanProgressPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = use(params);
  const router = useRouter();

  const [scan, setScan] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const fetchStatus = async () => {
    try {
      const res = await fetch(`/api/scans/${id}`);
      if (!res.ok) {
        throw new Error("Failed to retrieve assessment status.");
      }
      const data = await res.json();
      setScan(data.scan);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchStatus();

    const interval = setInterval(() => {
      if (
        !scan ||
        scan.status === "QUEUED" ||
        scan.status === "RUNNING"
      ) {
        fetchStatus();
      }
    }, 1500);

    return () => clearInterval(interval);
  }, [id, scan?.status]);

  if (loading) {
    return (
      <div className="max-w-4xl mx-auto px-4 py-24 text-center space-y-3">
        <RefreshCw className="w-8 h-8 text-[#FF0000] animate-spin mx-auto" />
        <p className="text-sm font-medium text-[#606060]">Connecting to security scanner engine…</p>
      </div>
    );
  }

  if (error || !scan) {
    return (
      <div className="max-w-md mx-auto px-4 py-20 text-center space-y-4">
        <AlertTriangle className="w-10 h-10 text-[#FF0000] mx-auto" />
        <h2 className="text-xl font-bold text-[#0F0F0F]">Assessment Error</h2>
        <p className="text-sm text-[#606060]">{error || "Scan record not found."}</p>
        <Link href="/scans" className="btn-secondary text-sm inline-block">
          Back to Assessments
        </Link>
      </div>
    );
  }

  const isCompleted =
    scan.status === "COMPLETED" ||
    scan.status === "COMPLETED_WITH_ERRORS" ||
    scan.status === "FAILED";

  const totalChecks = 20;
  const completedCount = scan.completedChecks || (scan.checkResults ? scan.checkResults.length : 0);
  const progressPercent = Math.min(100, Math.round((completedCount / totalChecks) * 100));

  const checkProgressMap = new Map();
  if (scan.scannerChecks) {
    for (const c of scan.scannerChecks) {
      checkProgressMap.set(c.check_id, c);
    }
  }
  if (scan.checkResults) {
    for (const c of scan.checkResults) {
      checkProgressMap.set(c.checkId, {
        check_id: c.checkId,
        name: c.checkName,
        category: c.category,
        status: c.status,
        execution_time_ms: c.executionTimeMs,
        summary: c.summary,
      });
    }
  }

  return (
    <div className="max-w-5xl mx-auto px-4 sm:px-6 lg:px-8 py-10 space-y-8">
      {/* Target Status Card */}
      <div className="bg-white border border-[#E5E5E5] rounded-xl p-6 shadow-[0_1px_2px_rgba(0,0,0,0.04)] space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-[#EEEEEE]">
          <div>
            <div className="flex items-center gap-2 mb-1.5">
              <span className="text-xs font-mono text-[#909090]">
                {scan.id}
              </span>
              <StatusBadge status={scan.status} type="scan" size="sm" />
            </div>
            <h1 className="text-2xl font-bold text-[#0F0F0F]">
              {scan.target?.hostname}
            </h1>
            <a
              href={scan.target?.normalizedUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="text-xs font-mono text-[#065FD4] hover:underline inline-flex items-center gap-1 mt-1 font-medium"
            >
              {scan.target?.normalizedUrl}
              <ExternalLink className="w-3.5 h-3.5" />
            </a>
          </div>

          {isCompleted && (
            <Link
              href={`/scans/${scan.id}/results`}
              className="btn-broadcast text-sm px-5 self-start flex items-center gap-1.5 shadow-sm"
            >
              <span>View Security Dossier</span>
              <ArrowRight className="w-4 h-4" />
            </Link>
          )}
        </div>

        {/* Progress Bar (Red Broadcast Accent) */}
        <div className="space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="text-[#606060] font-medium">
              Completed {completedCount} of {totalChecks} security checks across 4 categories
            </span>
            <span className="font-mono font-bold text-[#0F0F0F]">
              {progressPercent}%
            </span>
          </div>

          <div className="w-full bg-[#F2F2F2] rounded-full h-2.5 overflow-hidden">
            <div
              className={`h-full rounded-full transition-all duration-500 ${
                isCompleted ? "bg-[#2BA640]" : "bg-[#FF0000]"
              }`}
              style={{ width: `${progressPercent}%` }}
            />
          </div>

          {scan.currentCheck && !isCompleted && (
            <p className="text-xs text-[#FF0000] font-medium flex items-center gap-1.5 pt-1">
              <span className="w-2 h-2 rounded-full bg-[#FF0000] animate-ping" />
              Executing: {scan.currentCheck}
            </p>
          )}

          {scan.errorMessage && (
            <div className="flex items-center gap-2 text-xs text-[#FF0000] bg-[#FF0000]/10 border border-[#FF0000]/20 rounded-lg px-3.5 py-2">
              <AlertTriangle className="w-4 h-4 flex-shrink-0" />
              <span>{scan.errorMessage}</span>
            </div>
          )}
        </div>
      </div>

      {/* Completion Banner */}
      {isCompleted && (
        <div className="bg-[#2BA640]/10 border border-[#2BA640]/25 rounded-xl p-4 flex flex-col sm:flex-row items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-full bg-[#2BA640] text-white flex items-center justify-center flex-shrink-0">
              <Check className="w-5 h-5" />
            </div>
            <div>
              <p className="text-sm font-bold text-[#0F0F0F]">Full Assessment Complete</p>
              <p className="text-xs text-[#606060]">All 20 checks across all 4 categories executed.</p>
            </div>
          </div>
          <div className="flex items-center gap-2 flex-shrink-0">
            <Link href={`/scans/${scan.id}/results`} className="btn-primary text-xs px-4">
              Results
            </Link>
            <Link href={`/scans/${scan.id}/findings`} className="btn-secondary text-xs px-4">
              Findings
            </Link>
            <Link href={`/scans/${scan.id}/report`} className="btn-secondary text-xs px-4">
              Audit Report
            </Link>
          </div>
        </div>
      )}

      {/* Category-Wise Check Pipeline */}
      <div className="space-y-6">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-bold text-[#0F0F0F] flex items-center gap-2">
            <Activity className="w-4 h-4 text-[#FF0000]" />
            Security Check Pipeline (Category-Wise)
          </h2>
          <span className="text-xs font-mono font-medium text-[#606060]">
            {completedCount}/{totalChecks} Completed
          </span>
        </div>

        {CATEGORY_DEFINITIONS.map((catGroup, idx) => {
          const completedInCat = catGroup.checks.filter((c) => {
            const res = checkProgressMap.get(c.checkId);
            return res && res.status && res.status !== "PENDING" && res.status !== "RUNNING";
          }).length;

          return (
            <div
              key={idx}
              className="bg-white border border-[#E5E5E5] rounded-xl overflow-hidden shadow-[0_1px_2px_rgba(0,0,0,0.04)]"
            >
              {/* Category Header */}
              <div className="p-4 bg-[#F2F2F2] border-b border-[#E5E5E5] flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-full bg-[#FF0000]" />
                  <h3 className="text-sm font-bold text-[#0F0F0F]">{catGroup.title}</h3>
                </div>
                <span className="text-xs font-mono text-[#606060] font-semibold bg-white px-2.5 py-0.5 rounded-full border border-[#E5E5E5]">
                  {completedInCat} / {catGroup.checks.length}
                </span>
              </div>

              {/* Check Items */}
              <div className="p-3.5 space-y-2">
                {catGroup.checks.map((meta) => {
                  const checkData = checkProgressMap.get(meta.checkId);
                  const status = checkData ? checkData.status : "PENDING";
                  const isActive = scan.currentCheck === meta.checkId && !isCompleted;
                  const executionTime = checkData ? checkData.execution_time_ms : 0;
                  const summary = checkData ? checkData.summary : undefined;

                  return (
                    <CheckItem
                      key={meta.checkId}
                      checkId={meta.checkId}
                      name={meta.name}
                      category={meta.category}
                      status={status}
                      executionTimeMs={executionTime}
                      summary={summary}
                      isActive={isActive}
                    />
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
