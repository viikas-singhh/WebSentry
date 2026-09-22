import React from "react";
import { Check, X, AlertTriangle, AlertOctagon, Clock, Loader2 } from "lucide-react";

interface StatusBadgeProps {
  status: string;
  type?: "check" | "scan" | "finding";
  size?: "sm" | "md";
}

export function StatusBadge({ status, type = "check", size = "md" }: StatusBadgeProps) {
  const norm = (status || "").toUpperCase();

  const base = "inline-flex items-center font-medium rounded-md";
  const sizeClasses = size === "sm" ? "px-2 py-0.5 text-[11px] gap-1" : "px-2.5 py-1 text-xs gap-1.5";

  // Check statuses
  if (type === "check") {
    switch (norm) {
      case "PASS":
        return (
          <span className={`${base} ${sizeClasses} bg-ws-success-muted text-ws-success border border-ws-success-border`}>
            <Check className="w-3 h-3" />
            Pass
          </span>
        );
      case "FAIL":
        return (
          <span className={`${base} ${sizeClasses} bg-ws-error-muted text-ws-error border border-ws-error-border`}>
            <X className="w-3 h-3" />
            Fail
          </span>
        );
      case "WARNING":
        return (
          <span className={`${base} ${sizeClasses} bg-ws-warning-muted text-ws-warning border border-ws-warning-border`}>
            <AlertTriangle className="w-3 h-3" />
            Warning
          </span>
        );
      case "ERROR":
        return (
          <span className={`${base} ${sizeClasses} bg-ws-error-muted text-ws-error border border-ws-error-border`}>
            <AlertOctagon className="w-3 h-3" />
            Error
          </span>
        );
      case "SKIPPED":
      default:
        return (
          <span className={`${base} ${sizeClasses} bg-ws-bg-active text-ws-text-tertiary border border-ws-border`}>
            <Clock className="w-3 h-3" />
            Skipped
          </span>
        );
    }
  }

  // Scan statuses
  if (type === "scan") {
    switch (norm) {
      case "COMPLETED":
        return (
          <span className={`${base} ${sizeClasses} bg-ws-success-muted text-ws-success border border-ws-success-border`}>
            <span className="w-1.5 h-1.5 rounded-full bg-ws-success" />
            Completed
          </span>
        );
      case "COMPLETED_WITH_ERRORS":
        return (
          <span className={`${base} ${sizeClasses} bg-ws-warning-muted text-ws-warning border border-ws-warning-border`}>
            <span className="w-1.5 h-1.5 rounded-full bg-ws-warning" />
            Partial
          </span>
        );
      case "RUNNING":
        return (
          <span className={`${base} ${sizeClasses} bg-ws-accent-muted text-ws-accent border border-ws-accent-border`}>
            <Loader2 className="w-3 h-3 animate-spin" />
            Running
          </span>
        );
      case "QUEUED":
        return (
          <span className={`${base} ${sizeClasses} bg-ws-bg-active text-ws-text-tertiary border border-ws-border`}>
            <Clock className="w-3 h-3" />
            Queued
          </span>
        );
      case "FAILED":
      default:
        return (
          <span className={`${base} ${sizeClasses} bg-ws-error-muted text-ws-error border border-ws-error-border`}>
            <span className="w-1.5 h-1.5 rounded-full bg-ws-error" />
            Failed
          </span>
        );
    }
  }

  // Finding statuses
  switch (norm) {
    case "OPEN":
      return (
        <span className={`${base} ${sizeClasses} bg-ws-error-muted text-ws-error border border-ws-error-border`}>
          Open
        </span>
      );
    case "REVIEWED":
      return (
        <span className={`${base} ${sizeClasses} bg-ws-accent-muted text-ws-accent border border-ws-accent-border`}>
          Reviewed
        </span>
      );
    case "FALSE_POSITIVE":
      return (
        <span className={`${base} ${sizeClasses} bg-ws-bg-active text-ws-text-tertiary border border-ws-border`}>
          False Positive
        </span>
      );
    case "ACCEPTED_RISK":
      return (
        <span className={`${base} ${sizeClasses} bg-ws-warning-muted text-ws-warning border border-ws-warning-border`}>
          Risk Accepted
        </span>
      );
    case "RESOLVED":
      return (
        <span className={`${base} ${sizeClasses} bg-ws-success-muted text-ws-success border border-ws-success-border`}>
          Resolved
        </span>
      );
    default:
      return (
        <span className={`${base} ${sizeClasses} bg-ws-bg-active text-ws-text-tertiary border border-ws-border`}>
          {status}
        </span>
      );
  }
}
