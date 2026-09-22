"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { Plus, Shield, RefreshCw, Search, ExternalLink, ArrowUpRight, CheckCircle2, AlertTriangle } from "lucide-react";
import { StatusBadge } from "@/components/StatusBadge";
import { WebSentryLogo } from "@/components/WebSentryLogo";

interface ScanItem {
  id: string;
  status: string;
  scanProfile: string;
  environment: string;
  startedAt: string | null;
  completedAt: string | null;
  createdAt: string;
  target: {
    hostname: string;
    normalizedUrl: string;
  };
  _count: {
    checkResults: number;
    findings: number;
  };
}

export default function ScansHistoryPage() {
  const [scans, setScans] = useState<ScanItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [searchTerm, setSearchTerm] = useState("");
  const [statusFilter, setStatusFilter] = useState("ALL");

  const loadScans = async () => {
    try {
      const res = await fetch("/api/scans");
      if (res.ok) {
        const data = await res.json();
        setScans(data.scans || []);
      }
    } catch (err) {
      console.error("Error loading scans:", err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadScans();
  }, []);

  const filteredScans = scans.filter((s) => {
    const term = searchTerm.toLowerCase();
    const matchesSearch =
      s.target.hostname.toLowerCase().includes(term) ||
      s.target.normalizedUrl.toLowerCase().includes(term) ||
      s.status.toLowerCase().includes(term);

    const matchesStatus =
      statusFilter === "ALL"
        ? true
        : statusFilter === "COMPLETED"
        ? s.status === "COMPLETED" || s.status === "COMPLETED_WITH_ERRORS"
        : statusFilter === "RUNNING"
        ? s.status === "RUNNING" || s.status === "QUEUED"
        : statusFilter === "FINDINGS"
        ? s._count.findings > 0
        : true;

    return matchesSearch && matchesStatus;
  });

  const totalFindings = scans.reduce((acc, s) => acc + (s._count?.findings || 0), 0);
  const completedCount = scans.filter(
    (s) => s.status === "COMPLETED" || s.status === "COMPLETED_WITH_ERRORS"
  ).length;

  return (
    <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-10 space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <WebSentryLogo size={20} />
            <span className="text-xs font-bold uppercase tracking-wider text-[#FF0000]">
              Assessment Log
            </span>
          </div>
          <h1 className="text-2xl sm:text-3xl font-bold text-[#0F0F0F] tracking-tight">
            Security Scan Records
          </h1>
          <p className="text-sm text-[#606060] mt-0.5">
            Audit history, technical verification logs, and vulnerability dossiers.
          </p>
        </div>

        <div className="flex items-center gap-2.5 self-start sm:self-auto">
          <button
            onClick={() => {
              setLoading(true);
              loadScans();
            }}
            className="p-2.5 rounded-full bg-[#F2F2F2] border border-[#E5E5E5] text-[#606060] hover:text-[#0F0F0F] hover:bg-[#E8E8E8] transition-colors"
            title="Refresh Assessments"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? "animate-spin text-[#FF0000]" : ""}`} />
          </button>
          <Link
            href="/scan/new"
            className="btn-broadcast text-xs font-semibold px-4.5 h-9 flex items-center gap-1.5 shadow-sm"
          >
            <Plus className="w-4 h-4" />
            <span>Launch Scan</span>
          </Link>
        </div>
      </div>

      {/* Metrics Row */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <div className="bg-white border border-[#E5E5E5] rounded-xl p-3.5 shadow-[0_1px_2px_rgba(0,0,0,0.03)]">
          <div className="text-xl font-bold text-[#0F0F0F]">{scans.length}</div>
          <div className="text-xs font-semibold text-[#606060] uppercase tracking-wide">Total Assessments</div>
        </div>
        <div className="bg-white border border-[#E5E5E5] rounded-xl p-3.5 shadow-[0_1px_2px_rgba(0,0,0,0.03)]">
          <div className="text-xl font-bold text-[#2BA640]">{completedCount}</div>
          <div className="text-xs font-semibold text-[#606060] uppercase tracking-wide">Completed</div>
        </div>
        <div className="bg-white border border-[#E5E5E5] rounded-xl p-3.5 shadow-[0_1px_2px_rgba(0,0,0,0.03)]">
          <div className="text-xl font-bold text-[#FF0000]">{totalFindings}</div>
          <div className="text-xs font-semibold text-[#606060] uppercase tracking-wide">Total Deficiencies</div>
        </div>
        <div className="bg-white border border-[#E5E5E5] rounded-xl p-3.5 shadow-[0_1px_2px_rgba(0,0,0,0.03)]">
          <div className="text-xl font-bold text-[#065FD4]">20 Checks</div>
          <div className="text-xs font-semibold text-[#606060] uppercase tracking-wide">Per Assessment</div>
        </div>
      </div>

      {/* Filter / Search Bar */}
      <div className="bg-white border border-[#E5E5E5] rounded-2xl p-3 shadow-[0_1px_2px_rgba(0,0,0,0.04)] flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3">
        <div className="flex items-center gap-1.5 overflow-x-auto pb-1 sm:pb-0 scrollbar-none">
          <button
            onClick={() => setStatusFilter("ALL")}
            className={`chip text-xs ${statusFilter === "ALL" ? "chip-selected" : ""}`}
          >
            All ({scans.length})
          </button>
          <button
            onClick={() => setStatusFilter("COMPLETED")}
            className={`chip text-xs ${statusFilter === "COMPLETED" ? "chip-selected" : ""}`}
          >
            Completed ({completedCount})
          </button>
          <button
            onClick={() => setStatusFilter("FINDINGS")}
            className={`chip text-xs ${statusFilter === "FINDINGS" ? "chip-selected" : ""}`}
          >
            With Findings
          </button>
        </div>

        <div className="relative w-full sm:w-64">
          <Search className="w-3.5 h-3.5 text-[#909090] absolute left-3 top-2.5 pointer-events-none" />
          <input
            type="text"
            placeholder="Filter hostname or URL..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full pl-8 pr-3 py-1.5 text-xs bg-[#F2F2F2] border border-[#E5E5E5] rounded-full focus:bg-white focus:border-[#0F0F0F] focus:outline-none text-[#0F0F0F] placeholder-[#909090] transition-all"
          />
        </div>
      </div>

      {/* Table Card */}
      <div className="bg-white border border-[#E5E5E5] rounded-2xl overflow-hidden shadow-[0_1px_3px_rgba(0,0,0,0.04)]">
        {loading ? (
          <div className="p-16 text-center flex flex-col items-center gap-3">
            <RefreshCw className="w-6 h-6 animate-spin text-[#FF0000]" />
            <span className="text-xs font-semibold text-[#606060]">Retrieving security records…</span>
          </div>
        ) : filteredScans.length === 0 ? (
          <div className="p-16 text-center space-y-3">
            <Shield className="w-10 h-10 text-[#CCCCCC] mx-auto" />
            <div>
              <h3 className="text-base font-bold text-[#0F0F0F]">No matching records found</h3>
              <p className="text-xs text-[#606060] mt-0.5">
                {searchTerm ? "No assessments match your filter term." : "No scans have been launched yet."}
              </p>
            </div>
            {!searchTerm && (
              <Link href="/scan/new" className="btn-broadcast text-xs font-semibold px-4 py-2 inline-flex mt-2">
                Launch First Assessment
              </Link>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="bg-[#F8F8F8] text-[#606060] border-b border-[#E5E5E5] font-bold text-[11px] uppercase tracking-wider">
                  <th className="py-3 px-5">Target Domain</th>
                  <th className="py-3 px-5">Status</th>
                  <th className="py-3 px-5">Environment</th>
                  <th className="py-3 px-5">Deficiencies</th>
                  <th className="py-3 px-5">Timestamp</th>
                  <th className="py-3 px-5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EEEEEE]">
                {filteredScans.map((scan) => {
                  const isFinished =
                    scan.status === "COMPLETED" ||
                    scan.status === "COMPLETED_WITH_ERRORS" ||
                    scan.status === "FAILED";

                  return (
                    <tr key={scan.id} className="hover:bg-[#F9F9F9] transition-colors">
                      <td className="py-3.5 px-5">
                        <div className="font-bold text-[#0F0F0F]">{scan.target.hostname}</div>
                        <a
                          href={scan.target.normalizedUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-xs text-[#065FD4] hover:underline font-mono truncate max-w-xs block"
                        >
                          {scan.target.normalizedUrl}
                        </a>
                      </td>

                      <td className="py-3.5 px-5 whitespace-nowrap">
                        <StatusBadge status={scan.status} type="scan" size="sm" />
                      </td>

                      <td className="py-3.5 px-5 whitespace-nowrap">
                        <span className="text-xs font-medium text-[#606060] bg-[#F2F2F2] px-2.5 py-0.5 rounded-full border border-[#E5E5E5]">
                          {scan.environment}
                        </span>
                      </td>

                      <td className="py-3.5 px-5 whitespace-nowrap">
                        <span className={`text-xs font-bold px-2.5 py-0.5 rounded-full border ${
                          scan._count.findings > 0
                            ? "bg-[#FF0000]/10 text-[#FF0000] border-[#FF0000]/25"
                            : "bg-[#2BA640]/10 text-[#2BA640] border-[#2BA640]/25"
                        }`}>
                          {scan._count.findings} {scan._count.findings === 1 ? "finding" : "findings"}
                        </span>
                      </td>

                      <td className="py-3.5 px-5 whitespace-nowrap text-xs text-[#909090]">
                        {new Date(scan.createdAt).toLocaleDateString()}{" "}
                        <span className="font-mono text-[11px]">
                          {new Date(scan.createdAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
                        </span>
                      </td>

                      <td className="py-3.5 px-5 text-right whitespace-nowrap space-x-2">
                        {isFinished ? (
                          <>
                            <Link
                              href={`/scans/${scan.id}/results`}
                              className="text-xs font-semibold text-[#0F0F0F] bg-white px-3 py-1 rounded-full border border-[#E5E5E5] hover:bg-[#F2F2F2] transition-colors inline-block"
                            >
                              Results
                            </Link>
                            <Link
                              href={`/scans/${scan.id}/findings`}
                              className="text-xs font-semibold text-[#065FD4] bg-[#065FD4]/10 px-3 py-1 rounded-full border border-[#065FD4]/25 hover:bg-[#065FD4]/20 transition-colors inline-block"
                            >
                              Findings
                            </Link>
                          </>
                        ) : (
                          <Link
                            href={`/scans/${scan.id}`}
                            className="text-xs font-bold text-[#FF0000] bg-[#FF0000]/10 px-3 py-1 rounded-full border border-[#FF0000]/25 inline-block animate-pulse"
                          >
                            Live View
                          </Link>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
