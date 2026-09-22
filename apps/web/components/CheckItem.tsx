import React from "react";
import { Check, X, AlertTriangle, AlertOctagon, Clock, Loader2 } from "lucide-react";
import { StatusBadge } from "./StatusBadge";

interface CheckItemProps {
  checkId: string;
  name: string;
  category: string;
  status?: "PASS" | "FAIL" | "WARNING" | "ERROR" | "SKIPPED" | "RUNNING" | "PENDING";
  executionTimeMs?: number;
  summary?: string;
  isActive?: boolean;
}

export function CheckItem({
  checkId,
  name,
  category,
  status = "PENDING",
  executionTimeMs = 0,
  summary,
  isActive = false,
}: CheckItemProps) {
  const getIcon = () => {
    if (isActive) {
      return (
        <div className="w-8 h-8 rounded-full bg-[#FF0000]/10 border border-[#FF0000]/30 flex items-center justify-center flex-shrink-0">
          <Loader2 className="w-4 h-4 text-[#FF0000] animate-spin" />
        </div>
      );
    }
    switch (status) {
      case "PASS":
        return (
          <div className="w-8 h-8 rounded-full bg-[#2BA640]/10 border border-[#2BA640]/25 flex items-center justify-center flex-shrink-0">
            <Check className="w-4 h-4 text-[#2BA640]" />
          </div>
        );
      case "FAIL":
        return (
          <div className="w-8 h-8 rounded-full bg-[#FF0000]/10 border border-[#FF0000]/25 flex items-center justify-center flex-shrink-0">
            <X className="w-4 h-4 text-[#FF0000]" />
          </div>
        );
      case "WARNING":
        return (
          <div className="w-8 h-8 rounded-full bg-[#FB8C00]/10 border border-[#FB8C00]/25 flex items-center justify-center flex-shrink-0">
            <AlertTriangle className="w-4 h-4 text-[#FB8C00]" />
          </div>
        );
      case "ERROR":
        return (
          <div className="w-8 h-8 rounded-full bg-[#FF0000]/10 border border-[#FF0000]/25 flex items-center justify-center flex-shrink-0">
            <AlertOctagon className="w-4 h-4 text-[#FF0000]" />
          </div>
        );
      case "SKIPPED":
        return (
          <div className="w-8 h-8 rounded-full bg-[#F2F2F2] border border-[#E5E5E5] flex items-center justify-center flex-shrink-0">
            <Clock className="w-4 h-4 text-[#606060]" />
          </div>
        );
      case "PENDING":
      default:
        return (
          <div className="w-8 h-8 rounded-full bg-[#F2F2F2] border border-[#E5E5E5] flex items-center justify-center flex-shrink-0">
            <div className="w-2 h-2 rounded-full bg-[#909090]" />
          </div>
        );
    }
  };

  return (
    <div
      className={`p-3.5 rounded-xl border transition-all ${
        isActive
          ? "bg-[#FF0000]/5 border-[#FF0000]/30 shadow-sm"
          : status === "FAIL"
          ? "bg-[#FF0000]/5 border-[#FF0000]/20"
          : "bg-white border-[#E5E5E5] hover:border-[#CCCCCC] hover:shadow-[0_1px_4px_rgba(0,0,0,0.05)]"
      }`}
    >
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0">
          {getIcon()}
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="text-[11px] font-mono text-[#606060]">
                {checkId}
              </span>
              <h4 className="text-sm font-medium text-[#0F0F0F] truncate">{name}</h4>
            </div>
            <p className="text-xs text-[#606060] mt-0.5">{category}</p>
          </div>
        </div>

        <div className="flex items-center gap-2 flex-shrink-0">
          {executionTimeMs > 0 && (
            <span className="text-xs font-mono text-[#909090] hidden sm:inline">
              {executionTimeMs}ms
            </span>
          )}
          {isActive ? (
            <span className="text-xs font-medium text-[#FF0000] bg-[#FF0000]/10 px-2.5 py-0.5 rounded-full border border-[#FF0000]/20">
              Running
            </span>
          ) : status !== "PENDING" ? (
            <StatusBadge status={status} type="check" size="sm" />
          ) : (
            <span className="text-xs font-medium text-[#606060] bg-[#F2F2F2] px-2.5 py-0.5 rounded-full border border-[#E5E5E5]">
              Queued
            </span>
          )}
        </div>
      </div>

      {summary && (
        <div className="mt-2.5 pl-11 border-t border-[#EEEEEE] pt-2 text-xs text-[#606060] leading-relaxed">
          {summary}
        </div>
      )}
    </div>
  );
}
