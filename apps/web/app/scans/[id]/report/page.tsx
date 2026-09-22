"use client";

import React, { use } from "react";
import Link from "next/link";
import { ArrowLeft, Download } from "lucide-react";

export default function ReportPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = use(params);

  return (
    <div className="flex flex-col min-h-[calc(100vh-3.5rem)] bg-[#F2F2F2]">
      {/* Action Bar */}
      <div className="border-b border-[#E5E5E5] bg-white px-4 sm:px-8 py-3 flex items-center justify-between sticky top-14 z-30 shadow-[0_1px_2px_rgba(0,0,0,0.04)]">
        <Link
          href={`/scans/${id}/results`}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-[#606060] hover:text-[#065FD4] transition-colors"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>Back to Assessment Dossier</span>
        </Link>

        <a
          href={`/api/scans/${id}/report?download=true`}
          className="btn-broadcast text-xs px-4 py-2 flex items-center gap-1.5 shadow-sm"
        >
          <Download className="w-3.5 h-3.5" />
          <span>Download Audit Dossier</span>
        </a>
      </div>

      {/* Report Iframe Container */}
      <div className="flex-1 max-w-5xl w-full mx-auto p-4 sm:p-8">
        <div className="rounded-xl bg-white overflow-hidden min-h-[900px] border border-[#E5E5E5] shadow-sm">
          <iframe
            src={`/api/scans/${id}/report`}
            title="WebSentry Security Assessment Report"
            className="w-full h-full min-h-[950px] border-none"
          />
        </div>
      </div>
    </div>
  );
}
