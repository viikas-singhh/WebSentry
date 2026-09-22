"use client";

import React, { useEffect, useState, use } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  ArrowLeft,
  ExternalLink,
  Check,
  Copy,
  Lock,
} from "lucide-react";
import { SeverityBadge } from "@/components/SeverityBadge";
import { StatusBadge } from "@/components/StatusBadge";

export default function FindingDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = use(params);
  const router = useRouter();

  const [finding, setFinding] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [statusUpdating, setStatusUpdating] = useState(false);
  const [statusSuccessMessage, setStatusSuccessMessage] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    async function loadFinding() {
      try {
        const res = await fetch(`/api/findings/${id}`);
        if (res.ok) {
          const data = await res.json();
          setFinding(data.finding);
        }
      } catch (err) {
        console.error("Error loading finding:", err);
      } finally {
        setLoading(false);
      }
    }
    loadFinding();
  }, [id]);

  const handleStatusChange = async (newStatus: string) => {
    setStatusUpdating(true);
    setStatusSuccessMessage(null);
    try {
      const res = await fetch(`/api/findings/${id}/status`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: newStatus }),
      });
      if (res.ok) {
        const data = await res.json();
        setFinding((prev: any) => ({ ...prev, status: data.finding.status }));
        setStatusSuccessMessage(`Status updated to ${newStatus}`);
        setTimeout(() => setStatusSuccessMessage(null), 3000);
      }
    } catch (err) {
      console.error("Error updating status:", err);
    } finally {
      setStatusUpdating(false);
    }
  };

  const copyEvidence = () => {
    if (finding?.evidence) {
      navigator.clipboard.writeText(finding.evidence);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  if (loading) {
    return (
      <div className="max-w-4xl mx-auto px-4 py-24 text-center text-sm text-[#606060]">
        Loading vulnerability intelligence…
      </div>
    );
  }

  if (!finding) {
    return (
      <div className="max-w-md mx-auto px-4 py-20 text-center space-y-4">
        <h2 className="text-xl font-bold text-[#0F0F0F]">Finding Not Found</h2>
        <p className="text-sm text-[#606060]">No record found for ID: {id}</p>
        <Link href="/scans" className="btn-secondary text-sm inline-block">
          Back to Assessments
        </Link>
      </div>
    );
  }

  const references: string[] = finding.references
    ? typeof finding.references === "string"
      ? JSON.parse(finding.references)
      : finding.references
    : [];

  return (
    <div className="max-w-4xl mx-auto px-4 sm:px-6 lg:px-8 py-10 space-y-6">
      {/* Back Button */}
      <Link
        href={`/scans/${finding.scanId}/findings`}
        className="inline-flex items-center gap-1.5 text-xs font-medium text-[#606060] hover:text-[#065FD4] transition-colors"
      >
        <ArrowLeft className="w-3.5 h-3.5" />
        Back to Findings
      </Link>

      {/* Main Dossier Card */}
      <div className="bg-white border border-[#E5E5E5] rounded-xl p-6 sm:p-8 shadow-[0_1px_2px_rgba(0,0,0,0.04)] space-y-6">
        {/* Header Section */}
        <div className="flex flex-col md:flex-row md:items-start justify-between gap-5 pb-6 border-b border-[#EEEEEE]">
          <div className="space-y-3 max-w-xl">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={finding.severity} size="md" />
              <span className="text-xs font-mono text-[#909090]">{finding.checkId}</span>
              <span className="text-xs text-[#606060] bg-[#F2F2F2] px-2.5 py-0.5 rounded-full border border-[#E5E5E5]">
                {finding.category}
              </span>
              <span className="text-xs text-[#606060] bg-[#F2F2F2] px-2.5 py-0.5 rounded-full border border-[#E5E5E5]">
                Confidence: {finding.confidence}
              </span>
            </div>

            <h1 className="text-2xl font-bold text-[#0F0F0F] leading-snug">
              {finding.title}
            </h1>

            <div className="text-xs text-[#606060]">
              Target Host:{" "}
              <a
                href={finding.affectedUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="font-mono text-[#065FD4] hover:underline inline-flex items-center gap-1 ml-1 font-medium"
              >
                {finding.affectedUrl}
                <ExternalLink className="w-3 h-3" />
              </a>
            </div>
          </div>

          {/* Triage Status Box */}
          <div className="rounded-xl bg-[#F2F2F2] border border-[#E5E5E5] p-4 space-y-3 flex-shrink-0 w-full md:w-60 shadow-sm">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-bold uppercase tracking-wider text-[#606060]">
                Triage Status
              </span>
              <StatusBadge status={finding.status} type="finding" size="sm" />
            </div>

            <select
              value={finding.status}
              disabled={statusUpdating}
              onChange={(e) => handleStatusChange(e.target.value)}
              className="w-full text-xs py-2 px-3 bg-white text-[#0F0F0F] border border-[#E5E5E5] rounded-lg focus:border-[#0F0F0F] focus:outline-none font-medium cursor-pointer"
            >
              <option value="OPEN">Open</option>
              <option value="REVIEWED">Reviewed</option>
              <option value="FALSE_POSITIVE">False Positive</option>
              <option value="ACCEPTED_RISK">Risk Accepted</option>
              <option value="RESOLVED">Resolved</option>
            </select>

            {statusSuccessMessage && (
              <p className="text-xs text-[#2BA640] bg-[#2BA640]/10 px-2.5 py-1 rounded-md border border-[#2BA640]/20 font-medium flex items-center gap-1.5">
                <Check className="w-3.5 h-3.5" />
                {statusSuccessMessage}
              </p>
            )}
          </div>
        </div>

        {/* Content Sections */}
        <div className="space-y-6">
          {/* Description */}
          <section className="space-y-2">
            <h3 className="text-xs font-bold uppercase tracking-wider text-[#606060]">
              Description
            </h3>
            <div className="p-4 rounded-xl bg-[#F9F9F9] border border-[#E5E5E5] text-sm text-[#0F0F0F] leading-relaxed">
              {finding.description}
            </div>
          </section>

          {/* Security Impact */}
          <section className="space-y-2">
            <h3 className="text-xs font-bold uppercase tracking-wider text-[#FF0000]">
              Security Impact
            </h3>
            <div className="p-4 rounded-xl bg-[#FF0000]/5 border border-[#FF0000]/20 text-sm text-[#0F0F0F] leading-relaxed">
              {finding.impact}
            </div>
          </section>

          {/* Technical Evidence */}
          <section className="space-y-2">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-bold uppercase tracking-wider text-[#606060] flex items-center gap-1.5">
                <Lock className="w-3.5 h-3.5 text-[#2BA640]" />
                Technical Evidence (Sanitized)
              </h3>
              <button
                onClick={copyEvidence}
                className="text-xs font-medium text-[#0F0F0F] bg-white px-3 py-1 rounded-full border border-[#E5E5E5] hover:bg-[#F2F2F2] flex items-center gap-1.5 transition-colors shadow-sm"
              >
                <Copy className="w-3.5 h-3.5" />
                <span>{copied ? "Copied!" : "Copy Raw"}</span>
              </button>
            </div>
            <pre className="p-4 rounded-xl bg-white border border-[#E5E5E5] text-[#0F0F0F] text-xs font-mono overflow-x-auto whitespace-pre-wrap leading-relaxed shadow-sm">
              {finding.evidence}
            </pre>
            <p className="text-[11px] text-[#909090]">
              All sensitive secrets, passwords, cookies, and tokens have been automatically sanitized.
            </p>
          </section>

          {/* Remediation */}
          <section className="space-y-2">
            <h3 className="text-xs font-bold uppercase tracking-wider text-[#2BA640]">
              Remediation Guidance
            </h3>
            <div className="p-4 rounded-xl bg-[#2BA640]/5 border border-[#2BA640]/20 text-sm text-[#0F0F0F] leading-relaxed">
              {finding.remediation}
            </div>
          </section>

          {/* External References */}
          {references.length > 0 && (
            <section className="space-y-2">
              <h3 className="text-xs font-bold uppercase tracking-wider text-[#606060]">
                External References & Standards
              </h3>
              <div className="p-4 rounded-xl bg-[#F9F9F9] border border-[#E5E5E5] space-y-2">
                {references.map((ref, idx) => (
                  <a
                    key={idx}
                    href={ref}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-xs font-mono text-[#065FD4] hover:underline flex items-center gap-1.5"
                  >
                    <span>{ref}</span>
                    <ExternalLink className="w-3.5 h-3.5 flex-shrink-0" />
                  </a>
                ))}
              </div>
            </section>
          )}

          {/* Detection Timestamps */}
          <div className="pt-4 border-t border-[#EEEEEE] flex flex-wrap items-center justify-between text-xs text-[#909090] gap-2">
            <span>First Detected: {new Date(finding.createdAt).toUTCString()}</span>
            <span>Last Status Update: {new Date(finding.updatedAt).toUTCString()}</span>
          </div>
        </div>
      </div>
    </div>
  );
}
