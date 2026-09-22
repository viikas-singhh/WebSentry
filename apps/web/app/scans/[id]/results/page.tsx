"use client";

import React, { useEffect, useState, use } from "react";
import Link from "next/link";
import {
  Shield,
  FileText,
  ListFilter,
  ExternalLink,
  ChevronDown,
  ChevronUp,
  Layers,
  AlertTriangle,
} from "lucide-react";
import { StatusBadge } from "@/components/StatusBadge";
import { SeverityBadge } from "@/components/SeverityBadge";

const ORDERED_CATEGORIES = [
  "Category 1: Critical Vulnerabilities",
  "Category 2: Common & Dangerous Vulnerabilities",
  "Category 3: Best Practices & Policy Checks",
  "Category 4: Information Gathering & Fingerprinting",
];

export default function ScanResultsPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = use(params);

  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [expandedCheckId, setExpandedCheckId] = useState<string | null>(null);
  const [selectedCategoryTab, setSelectedCategoryTab] = useState<string>("ALL");

  useEffect(() => {
    async function loadResults() {
      try {
        const res = await fetch(`/api/scans/${id}/results`);
        if (res.ok) {
          const resData = await res.json();
          setData(resData);
        }
      } catch (err) {
        console.error("Error loading scan results:", err);
      } finally {
        setLoading(false);
      }
    }
    loadResults();
  }, [id]);

  if (loading) {
    return (
      <div className="max-w-5xl mx-auto px-4 py-24 text-center space-y-3">
        <Shield className="w-8 h-8 text-[#FF0000] mx-auto animate-pulse" />
        <p className="text-sm font-medium text-[#606060]">Loading security assessment dossier…</p>
      </div>
    );
  }

  if (!data || !data.scan) {
    return (
      <div className="max-w-md mx-auto px-4 py-20 text-center space-y-4">
        <h2 className="text-xl font-bold text-[#0F0F0F]">No Data Available</h2>
        <p className="text-sm text-[#606060]">Could not retrieve results for assessment {id}.</p>
        <Link href="/scans" className="btn-secondary text-sm inline-block">
          Back to Assessments
        </Link>
      </div>
    );
  }

  const { scan, metrics } = data;
  const { severitySummary } = metrics;

  // Group check results by category
  const checksByCategory: Record<string, any[]> = {};
  for (const cat of ORDERED_CATEGORIES) {
    checksByCategory[cat] = [];
  }

  for (const cr of (scan.checkResults || [])) {
    const rawCat = cr.category || "";
    const matched =
      ORDERED_CATEGORIES.find(
        (c) =>
          rawCat.startsWith(c) ||
          c.startsWith(rawCat) ||
          (c.includes("Category 1") && rawCat.includes("Category 1")) ||
          (c.includes("Category 2") && rawCat.includes("Category 2")) ||
          (c.includes("Category 3") && rawCat.includes("Category 3")) ||
          (c.includes("Category 4") && rawCat.includes("Category 4"))
      ) || ORDERED_CATEGORIES[0];

    if (!checksByCategory[matched]) {
      checksByCategory[matched] = [];
    }
    checksByCategory[matched].push(cr);
  }

  // Calculate stats per category
  const categoryStats = ORDERED_CATEGORIES.map((catName) => {
    const checksInCat = checksByCategory[catName] || [];
    const passed = checksInCat.filter((c) => c.status === "PASS").length;
    const failed = checksInCat.filter((c) => c.status === "FAIL").length;
    const warnings = checksInCat.filter((c) => c.status === "WARNING").length;
    const errors = checksInCat.filter((c) => c.status === "ERROR").length;
    return {
      category: catName,
      total: checksInCat.length,
      passed,
      failed,
      warnings,
      errors,
    };
  });

  return (
    <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-10 space-y-8">
      {/* Header Card */}
      <div className="bg-white border border-[#E5E5E5] rounded-xl p-6 shadow-[0_1px_2px_rgba(0,0,0,0.04)] space-y-6">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-5 border-b border-[#EEEEEE]">
          <div>
            <div className="flex items-center gap-2 mb-1.5">
              <span className="text-xs font-mono text-[#909090]">{scan.id}</span>
              <StatusBadge status={scan.status} type="scan" size="sm" />
              <span className="text-xs font-medium text-[#606060] bg-[#F2F2F2] px-2.5 py-0.5 rounded-full border border-[#E5E5E5]">
                {scan.environment}
              </span>
            </div>
            <h1 className="text-2xl font-bold text-[#0F0F0F]">
              {scan.target.hostname}
            </h1>
            <a
              href={scan.target.normalizedUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="text-xs font-mono text-[#065FD4] hover:underline inline-flex items-center gap-1 mt-1 font-medium"
            >
              {scan.target.normalizedUrl}
              <ExternalLink className="w-3.5 h-3.5" />
            </a>
          </div>

          <div className="flex items-center gap-2.5 flex-shrink-0">
            <Link
              href={`/scans/${scan.id}/findings`}
              className="btn-broadcast text-xs px-4 py-2 flex items-center gap-1.5 shadow-sm"
            >
              <ListFilter className="w-3.5 h-3.5" />
              <span>Findings ({scan.findings?.length ?? 0})</span>
            </Link>
            <a
              href={`/api/scans/${scan.id}/report`}
              target="_blank"
              rel="noopener noreferrer"
              className="btn-secondary text-xs px-4 py-2 flex items-center gap-1.5"
            >
              <FileText className="w-3.5 h-3.5" />
              <span>Audit Report</span>
            </a>
          </div>
        </div>

        {/* High-Level Metric Tiles */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3.5">
          <div className="rounded-xl p-4 bg-[#F2F2F2] border border-[#E5E5E5] space-y-1">
            <div className="text-xs font-semibold text-[#606060] uppercase tracking-wider">Total Checks</div>
            <div className="text-2xl font-bold text-[#0F0F0F]">{metrics.totalChecks}</div>
          </div>
          <div className="rounded-xl p-4 bg-[#2BA640]/10 border border-[#2BA640]/25 space-y-1">
            <div className="text-xs font-semibold text-[#2BA640] uppercase tracking-wider">Passed</div>
            <div className="text-2xl font-bold text-[#2BA640]">{metrics.passed}</div>
          </div>
          <div className="rounded-xl p-4 bg-[#FF0000]/10 border border-[#FF0000]/25 space-y-1">
            <div className="text-xs font-semibold text-[#FF0000] uppercase tracking-wider">Failed</div>
            <div className="text-2xl font-bold text-[#FF0000]">{metrics.failed}</div>
          </div>
          <div className="rounded-xl p-4 bg-[#FB8C00]/10 border border-[#FB8C00]/25 space-y-1">
            <div className="text-xs font-semibold text-[#FB8C00] uppercase tracking-wider">Warnings</div>
            <div className="text-2xl font-bold text-[#FB8C00]">{metrics.warnings}</div>
          </div>
        </div>
      </div>

      {/* ── Category-Wise Status Breakdown (The 4 Categories) ── */}
      <div className="space-y-4">
        <div>
          <h2 className="text-lg font-bold text-[#0F0F0F] flex items-center gap-2">
            <Layers className="w-4 h-4 text-[#FF0000]" />
            Category-Wise Assessment Summary
          </h2>
          <p className="text-xs text-[#606060]">High-level status breakdown across the 4 defense categories.</p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {categoryStats.map((stat, idx) => (
            <div
              key={idx}
              className={`bg-white border rounded-xl p-4 shadow-[0_1px_2px_rgba(0,0,0,0.04)] space-y-2.5 ${
                stat.failed > 0 ? "border-[#FF0000]/40" : "border-[#E5E5E5]"
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-bold uppercase tracking-wider text-[#606060]">
                  Category {idx + 1}
                </span>
                <span className={`text-[11px] font-bold px-2 py-0.5 rounded-full border ${
                  stat.failed > 0
                    ? "bg-[#FF0000]/10 text-[#FF0000] border-[#FF0000]/25"
                    : stat.warnings > 0
                    ? "bg-[#FB8C00]/10 text-[#FB8C00] border-[#FB8C00]/25"
                    : "bg-[#2BA640]/10 text-[#2BA640] border-[#2BA640]/25"
                }`}>
                  {stat.failed > 0 ? `${stat.failed} Failed` : stat.warnings > 0 ? `${stat.warnings} Warn` : "Pass"}
                </span>
              </div>

              <h4 className="text-xs font-bold text-[#0F0F0F] line-clamp-1">
                {stat.category.replace(/Category \d+:\s*/, "")}
              </h4>

              <div className="grid grid-cols-3 gap-1 pt-1 text-center text-xs">
                <div className="bg-[#F2F2F2] p-1.5 rounded-lg">
                  <div className="text-[10px] text-[#606060]">Checks</div>
                  <div className="font-bold text-[#0F0F0F]">{stat.total}</div>
                </div>
                <div className="bg-[#2BA640]/10 p-1.5 rounded-lg text-[#2BA640]">
                  <div className="text-[10px]">Pass</div>
                  <div className="font-bold">{stat.passed}</div>
                </div>
                <div className="bg-[#FF0000]/10 p-1.5 rounded-lg text-[#FF0000]">
                  <div className="text-[10px]">Fail</div>
                  <div className="font-bold">{stat.failed}</div>
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Severity Breakdown Card */}
      <div className="bg-white border border-[#E5E5E5] rounded-xl p-6 shadow-[0_1px_2px_rgba(0,0,0,0.04)] space-y-4">
        <div className="flex items-center justify-between pb-3 border-b border-[#EEEEEE]">
          <h3 className="text-sm font-bold text-[#0F0F0F] uppercase tracking-wider">Severity Breakdown</h3>
          <span className="text-xs text-[#606060] font-medium">
            {scan.findings?.length ?? 0} total findings detected
          </span>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
          {[
            { label: "Critical", count: severitySummary.CRITICAL, color: "text-[#FF0000] bg-[#FF0000]/10 border-[#FF0000]/25" },
            { label: "High", count: severitySummary.HIGH, color: "text-[#D84315] bg-[#FB8C00]/10 border-[#FB8C00]/25" },
            { label: "Medium", count: severitySummary.MEDIUM, color: "text-[#FB8C00] bg-[#FB8C00]/10 border-[#FB8C00]/25" },
            { label: "Low", count: severitySummary.LOW, color: "text-[#065FD4] bg-[#065FD4]/10 border-[#065FD4]/25" },
            { label: "Info", count: severitySummary.INFORMATIONAL, color: "text-[#606060] bg-[#F2F2F2] border-[#E5E5E5]" },
          ].map((s) => (
            <div key={s.label} className={`rounded-xl p-3.5 border text-center space-y-0.5 ${s.color}`}>
              <div className="text-2xl font-bold">{s.count}</div>
              <div className="text-[11px] font-semibold uppercase tracking-wider">{s.label}</div>
            </div>
          ))}
        </div>
      </div>

      {/* ── Category-Wise Check Results Table ── */}
      <div className="space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-bold text-[#0F0F0F]">Category-Wise Security Check Results</h3>
            <p className="text-xs text-[#606060] mt-0.5">
              Click any check to inspect technical evidence, vulnerability impact, and remediation guidance.
            </p>
          </div>

          {/* Category Filter Chips */}
          <div className="flex items-center gap-1.5 overflow-x-auto pb-1">
            <button
              onClick={() => setSelectedCategoryTab("ALL")}
              className={`chip text-xs ${selectedCategoryTab === "ALL" ? "chip-selected" : ""}`}
            >
              All Categories
            </button>
            {ORDERED_CATEGORIES.map((cat, i) => (
              <button
                key={cat}
                onClick={() => setSelectedCategoryTab(cat)}
                className={`chip text-xs ${selectedCategoryTab === cat ? "chip-selected" : ""}`}
              >
                Category {i + 1}
              </button>
            ))}
          </div>
        </div>

        {ORDERED_CATEGORIES.filter((cat) => selectedCategoryTab === "ALL" || selectedCategoryTab === cat).map((categoryName) => {
          const catChecks = checksByCategory[categoryName] || [];
          if (catChecks.length === 0) return null;

          return (
            <div
              key={categoryName}
              className="bg-white border border-[#E5E5E5] rounded-xl overflow-hidden shadow-[0_1px_2px_rgba(0,0,0,0.04)]"
            >
              {/* Category Subheader */}
              <div className="p-4 bg-[#F2F2F2] border-b border-[#E5E5E5] flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-full bg-[#FF0000]" />
                  <h4 className="text-sm font-bold text-[#0F0F0F]">{categoryName}</h4>
                </div>
                <span className="text-xs font-mono text-[#606060] font-medium">
                  {catChecks.length} checks
                </span>
              </div>

              {/* Table */}
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-sm">
                  <thead>
                    <tr className="bg-white text-[#606060] border-b border-[#EEEEEE] font-semibold text-xs uppercase tracking-wider">
                      <th className="py-3 px-5">ID</th>
                      <th className="py-3 px-5">Security Check</th>
                      <th className="py-3 px-5">Result</th>
                      <th className="py-3 px-5">Latency</th>
                      <th className="py-3 px-5 text-right">Details</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#EEEEEE]">
                    {catChecks.map((cr: any) => {
                      const isExpanded = expandedCheckId === cr.id;
                      return (
                        <React.Fragment key={cr.id}>
                          <tr
                            className="hover:bg-[#F9F9F9] transition-colors cursor-pointer select-none"
                            onClick={() => setExpandedCheckId(isExpanded ? null : cr.id)}
                          >
                            <td className="py-3.5 px-5 font-mono text-[#065FD4] text-xs font-medium">
                              {cr.checkId}
                            </td>
                            <td className="py-3.5 px-5 font-semibold text-[#0F0F0F]">
                              {cr.checkName}
                            </td>
                            <td className="py-3.5 px-5 whitespace-nowrap">
                              <StatusBadge status={cr.status} type="check" size="sm" />
                            </td>
                            <td className="py-3.5 px-5 text-[#909090] font-mono text-xs">
                              {cr.executionTimeMs}ms
                            </td>
                            <td className="py-3.5 px-5 text-right">
                              <button
                                type="button"
                                className="text-xs font-medium text-[#0F0F0F] bg-white px-3 py-1 rounded-full border border-[#E5E5E5] hover:bg-[#F2F2F2] transition-colors inline-flex items-center gap-1"
                                aria-label="Toggle details"
                              >
                                <span>{isExpanded ? "Hide" : "Inspect"}</span>
                                {isExpanded ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
                              </button>
                            </td>
                          </tr>
                          {isExpanded && (
                            <tr className="bg-[#F8F8F8]">
                              <td colSpan={5} className="p-6 space-y-4 text-xs">
                                <div className="space-y-1.5">
                                  <span className="text-xs font-bold text-[#0F0F0F] uppercase tracking-wider block">
                                    Summary
                                  </span>
                                  <p className="text-[#0F0F0F] text-sm leading-relaxed">{cr.summary}</p>
                                </div>

                                {cr.evidence && (
                                  <div className="space-y-1.5">
                                    <span className="text-xs font-bold text-[#606060] uppercase tracking-wider block">
                                      Technical Evidence (Sanitized)
                                    </span>
                                    <pre className="p-4 rounded-xl bg-white border border-[#E5E5E5] text-[#0F0F0F] text-xs font-mono overflow-x-auto whitespace-pre-wrap leading-relaxed shadow-sm">
                                      {cr.evidence}
                                    </pre>
                                  </div>
                                )}

                                {cr.remediation && (
                                  <div className="space-y-1.5">
                                    <span className="text-xs font-bold text-[#2BA640] uppercase tracking-wider block">
                                      Recommended Remediation
                                    </span>
                                    <p className="text-[#0F0F0F] text-sm leading-relaxed">{cr.remediation}</p>
                                  </div>
                                )}
                              </td>
                            </tr>
                          )}
                        </React.Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
