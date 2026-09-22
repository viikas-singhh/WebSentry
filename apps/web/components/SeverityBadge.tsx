import React from "react";

interface SeverityBadgeProps {
  severity: string;
  size?: "sm" | "md" | "lg";
}

export function SeverityBadge({ severity, size = "md" }: SeverityBadgeProps) {
  const norm = (severity || "").toUpperCase();

  const sizeClasses = {
    sm: "px-2 py-0.5 text-[10px]",
    md: "px-2.5 py-0.5 text-[11px]",
    lg: "px-3 py-1 text-xs",
  }[size];

  const base = "inline-flex items-center font-medium rounded-full uppercase tracking-wider gap-1.5";

  switch (norm) {
    case "CRITICAL":
      return (
        <span className={`${base} ${sizeClasses} bg-[#FF0000]/10 text-[#FF0000] border border-[#FF0000]/25 font-bold`}>
          <span className="w-1.5 h-1.5 rounded-full bg-[#FF0000] animate-pulse" />
          Critical
        </span>
      );
    case "HIGH":
      return (
        <span className={`${base} ${sizeClasses} bg-[#FB8C00]/10 text-[#D84315] border border-[#FB8C00]/25 font-semibold`}>
          <span className="w-1.5 h-1.5 rounded-full bg-[#D84315]" />
          High
        </span>
      );
    case "MEDIUM":
      return (
        <span className={`${base} ${sizeClasses} bg-[#FB8C00]/10 text-[#FB8C00] border border-[#FB8C00]/25 font-semibold`}>
          <span className="w-1.5 h-1.5 rounded-full bg-[#FB8C00]" />
          Medium
        </span>
      );
    case "LOW":
      return (
        <span className={`${base} ${sizeClasses} bg-[#065FD4]/10 text-[#065FD4] border border-[#065FD4]/25 font-medium`}>
          <span className="w-1.5 h-1.5 rounded-full bg-[#065FD4]" />
          Low
        </span>
      );
    case "INFORMATIONAL":
    default:
      return (
        <span className={`${base} ${sizeClasses} bg-[#F2F2F2] text-[#606060] border border-[#E5E5E5] font-medium`}>
          <span className="w-1.5 h-1.5 rounded-full bg-[#606060]" />
          Info
        </span>
      );
  }
}
