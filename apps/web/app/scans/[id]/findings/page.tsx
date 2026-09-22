"use client";

import React, { useEffect, useState, use } from "react";
import Link from "next/link";
import {
  Shield,
  Search,
  ArrowLeft,
  FileText,
  RefreshCw,
} from "lucide-react";
import { SeverityBadge } from "@/components/SeverityBadge";
import { StatusBadge } from "@/components/StatusBadge";

export default function FindingsPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = use(params);

  const [findings, setFindings] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  // Filters
  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [confidenceFilter, setConfidenceFilter] = useState("ALL");
  const [categoryFilter, setCategoryFilter] = useState("ALL");
  const [searchTerm, setSearchTerm] = useState("");

  const loadFindings = async () => {
    setLoading(true);
    try {
      const queryParams = new URLSearchParams();
      if (severityFilter !== "ALL") queryParams.set("severity", severityFilter);
      if (statusFilter !== "ALL") queryParams.set("status", statusFilter);
      if (confidenceFilter !== "ALL") queryParams.set("confidence", confidenceFilter);
      if (categoryFilter !== "ALL") queryParams.set("category", categoryFilter);
      if (searchTerm.trim()) queryParams.set("search", searchTerm.trim());

      const res = await fetch(`/api/scans/${id}/findings?${queryParams.toString()}`);
      if (res.ok) {
        const data = await res.json();
        setFindings(data.findings || []);
      }
    } catch (err) {
      console.error("Error loading findings:", err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadFindings();
  }, [id, severityFilter, statusFilter, confidenceFilter, categoryFilter]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    loadFindings();
  };

  const categories = [
    "ALL",
    "Category 1: Critical Vulnerabilities",
    "Category 2: Common & Dangerous Vulnerabilities",
    "Category 3: Best Practices & Policy Checks",
    "Category 4: Information Gathering & Fingerprinting",
  ];

  const selectClass =
    "w-full text-xs py-2 px-3 bg-white text-[#0F0F0F] rounded-lg border border-[#E5E5E5] focus:border-[#0F0F0F] focus:outline-none transition-all";

  return (
    <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-10 space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <Link
            href={`/scans/${id}/results`}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-[#606060] hover:text-[#065FD4] mb-2 transition-colors"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            Back to Assessment Dossier
          </Link>
          <h1 className="text-2xl font-bold text-[#0F0F0F]">
            Vulnerability Findings
          </h1>
          <p className="text-sm text-[#606060] mt-0.5">
            Filter, inspect, and triage detected security exposures category-wise.
          </p>
        </div>

        <a
          href={`/api/scans/${id}/report`}
          target="_blank"
          rel="noopener noreferrer"
          className="btn-secondary text-xs self-start flex items-center gap-1.5 shadow-sm"
        >
          <FileText className="w-3.5 h-3.5" />
          <span>Export Audit Report</span>
        </a>
      </div>

      {/* Filters Card */}
      <div className="bg-white border border-[#E5E5E5] rounded-xl p-4 shadow-[0_1px_2px_rgba(0,0,0,0.04)] space-y-3">
        <form onSubmit={handleSearchSubmit} className="flex gap-2">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-[#909090] absolute left-3.5 top-2.5 pointer-events-none" />
            <input
              type="text"
              placeholder="Search findings by title, description, or CVE…"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="w-full pl-10 pr-3.5 py-2 text-xs bg-[#F2F2F2] border border-[#E5E5E5] rounded-full focus:bg-white focus:border-[#0F0F0F] focus:outline-none text-[#0F0F0F] placeholder-[#909090] transition-all"
            />
          </div>
          <button type="submit" className="btn-primary px-5 py-2 text-xs">
            Filter
          </button>
        </form>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-3 border-t border-[#EEEEEE]">
          <div>
            <label className="block text-[11px] font-semibold uppercase tracking-wider text-[#606060] mb-1">
              Category
            </label>
            <select value={categoryFilter} onChange={(e) => setCategoryFilter(e.target.value)} className={selectClass}>
              {categories.map((c) => (
                <option key={c} value={c}>{c === "ALL" ? "All Categories" : c}</option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-[11px] font-semibold uppercase tracking-wider text-[#606060] mb-1">
              Severity
            </label>
            <select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)} className={selectClass}>
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
              <option value="INFORMATIONAL">Info</option>
            </select>
          </div>
          <div>
            <label className="block text-[11px] font-semibold uppercase tracking-wider text-[#606060] mb-1">
              Triage Status
            </label>
            <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className={selectClass}>
              <option value="ALL">All Statuses</option>
              <option value="OPEN">Open</option>
              <option value="REVIEWED">Reviewed</option>
              <option value="FALSE_POSITIVE">False Positive</option>
              <option value="ACCEPTED_RISK">Risk Accepted</option>
              <option value="RESOLVED">Resolved</option>
            </select>
          </div>
          <div>
            <label className="block text-[11px] font-semibold uppercase tracking-wider text-[#606060] mb-1">
              Confidence
            </label>
            <select value={confidenceFilter} onChange={(e) => setConfidenceFilter(e.target.value)} className={selectClass}>
              <option value="ALL">All Confidence Levels</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>
          </div>
        </div>
      </div>

      {/* Findings Table */}
      <div className="bg-white border border-[#E5E5E5] rounded-xl overflow-hidden shadow-[0_1px_2px_rgba(0,0,0,0.04)]">
        {loading ? (
          <div className="p-16 text-center flex flex-col items-center gap-2">
            <RefreshCw className="w-6 h-6 animate-spin text-[#FF0000]" />
            <span className="text-xs text-[#606060]">Loading findings…</span>
          </div>
        ) : findings.length === 0 ? (
          <div className="p-16 text-center space-y-3">
            <Shield className="w-10 h-10 text-[#909090] mx-auto" />
            <h3 className="text-base font-semibold text-[#0F0F0F]">No findings match active filters</h3>
            <p className="text-xs text-[#606060]">Try adjusting category, severity, status, or search terms.</p>
          </div>
        ) : (
          <div className="overflow-x-auto text-xs">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-[#F2F2F2] text-[#606060] border-b border-[#E5E5E5] font-semibold uppercase tracking-wider text-[11px]">
                  <th className="py-3 px-5">Severity</th>
                  <th className="py-3 px-5">Finding Title</th>
                  <th className="py-3 px-5">Category</th>
                  <th className="py-3 px-5">Status</th>
                  <th className="py-3 px-5">Target Host</th>
                  <th className="py-3 px-5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EEEEEE]">
                {findings.map((finding) => (
                  <tr key={finding.id} className="hover:bg-[#F9F9F9] transition-colors">
                    <td className="py-3.5 px-5 whitespace-nowrap">
                      <SeverityBadge severity={finding.severity} size="sm" />
                    </td>
                    <td className="py-3.5 px-5">
                      <Link
                        href={`/findings/${finding.id}`}
                        className="text-sm font-semibold text-[#0F0F0F] hover:text-[#065FD4] block transition-colors"
                      >
                        {finding.title}
                      </Link>
                      <span className="text-[11px] font-mono text-[#909090]">
                        {finding.checkId}
                      </span>
                    </td>
                    <td className="py-3.5 px-5 text-[#606060] whitespace-nowrap">
                      <span className="bg-[#F2F2F2] px-2 py-0.5 rounded text-[11px] border border-[#E5E5E5]">
                        {finding.category}
                      </span>
                    </td>
                    <td className="py-3.5 px-5 whitespace-nowrap">
                      <StatusBadge status={finding.status} type="finding" size="sm" />
                    </td>
                    <td className="py-3.5 px-5 text-xs font-mono text-[#909090] truncate max-w-xs">
                      {finding.affectedUrl}
                    </td>
                    <td className="py-3.5 px-5 text-right whitespace-nowrap">
                      <Link
                        href={`/findings/${finding.id}`}
                        className="text-xs font-medium text-[#0F0F0F] bg-white px-3 py-1 rounded-full border border-[#E5E5E5] hover:bg-[#F2F2F2] transition-colors inline-block"
                      >
                        Details →
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
