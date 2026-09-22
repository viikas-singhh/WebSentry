"use client";

import React, { useState, useEffect, Suspense } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { AlertTriangle, ArrowRight, Check, Globe, Lock, Shield, Layers, Radio, Sparkles } from "lucide-react";
import { validateAndNormalizeTargetUrl } from "@/lib/url-validator";
import { WebSentryLogo } from "@/components/WebSentryLogo";

function ScanConfigContent() {
  const router = useRouter();
  const searchParams = useSearchParams();

  const [targetUrl, setTargetUrl] = useState("");
  const [scanName, setScanName] = useState("");
  const [environment, setEnvironment] = useState("Production");
  const [scanProfile, setScanProfile] = useState("basic");
  const [isAuthorized, setIsAuthorized] = useState(false);

  const [normalizedPreview, setNormalizedPreview] = useState<string | null>(null);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [serverError, setServerError] = useState<string | null>(null);

  useEffect(() => {
    const qTarget = searchParams.get("target");
    if (qTarget) {
      setTargetUrl(qTarget);
      updateNormalizedPreview(qTarget);
    }
  }, [searchParams]);

  const updateNormalizedPreview = (input: string) => {
    if (!input.trim()) {
      setNormalizedPreview(null);
      setValidationError(null);
      return;
    }
    const res = validateAndNormalizeTargetUrl(input);
    if (res.isValid && res.normalizedUrl) {
      setNormalizedPreview(res.normalizedUrl);
      setValidationError(null);
    } else {
      setNormalizedPreview(null);
      setValidationError(res.error || "Invalid target URL syntax.");
    }
  };

  const handleUrlChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const val = e.target.value;
    setTargetUrl(val);
    updateNormalizedPreview(val);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setServerError(null);

    const valRes = validateAndNormalizeTargetUrl(targetUrl);
    if (!valRes.isValid || !valRes.normalizedUrl) {
      setValidationError(valRes.error || "Valid target URL required.");
      return;
    }

    if (!isAuthorized) {
      setServerError("You must certify legal authorization to assess this host.");
      return;
    }

    setIsSubmitting(true);

    try {
      const res = await fetch("/api/scans", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetUrl: valRes.normalizedUrl,
          scanProfile,
          environment,
          scanName: scanName.trim() || undefined,
        }),
      });

      const data = await res.json();

      if (!res.ok) {
        throw new Error(data.error || "Failed to initialize security assessment.");
      }

      router.push(`/scans/${data.scanId}`);
    } catch (err: any) {
      setServerError(err.message || "Internal error initiating scan.");
      setIsSubmitting(false);
    }
  };

  const inputClass =
    "w-full px-3.5 py-2.5 bg-[#FFFFFF] text-[#0F0F0F] placeholder-[#909090] rounded-xl border border-[#E5E5E5] focus:border-[#0F0F0F] focus:ring-1 focus:ring-[#0F0F0F] focus:outline-none text-sm transition-all";

  return (
    <div className="max-w-2xl mx-auto px-4 sm:px-6 lg:px-8 py-10 space-y-6">
      {/* Header with Logo */}
      <div className="flex items-center justify-between">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <span className="text-xs font-bold uppercase tracking-wider text-[#FF0000] bg-[#FF0000]/10 px-2 py-0.5 rounded-full">
              Assessment Setup
            </span>
            <span className="text-xs font-semibold text-[#606060]">· 20 Active Controls</span>
          </div>
          <h1 className="text-2xl sm:text-3xl font-bold text-[#0F0F0F] tracking-tight">
            Configure Security Scan
          </h1>
          <p className="text-sm text-[#606060]">
            Target web asset will be evaluated non-destructively across all 4 vulnerability categories.
          </p>
        </div>
        <div className="hidden sm:block">
          <WebSentryLogo size={44} />
        </div>
      </div>

      <form onSubmit={handleSubmit} className="bg-white border border-[#E5E5E5] rounded-2xl p-6 sm:p-8 shadow-[0_1px_3px_rgba(0,0,0,0.04)] space-y-6">
        {/* Target URL */}
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <label htmlFor="target-url" className="block text-sm font-semibold text-[#0F0F0F]">
              Target URL / Hostname <span className="text-[#FF0000]">*</span>
            </label>
            <span className="text-xs text-[#909090]">HTTPS preferred</span>
          </div>

          <div className="relative">
            <Globe className="w-4 h-4 text-[#606060] absolute left-3.5 top-3.5 pointer-events-none" />
            <input
              type="text"
              id="target-url"
              value={targetUrl}
              onChange={handleUrlChange}
              placeholder="https://app.example.com"
              className={`${inputClass} pl-10 font-mono`}
              required
              autoFocus
            />
          </div>

          {normalizedPreview && (
            <div className="flex items-center gap-2 text-xs text-[#2BA640] bg-[#2BA640]/10 border border-[#2BA640]/25 rounded-xl px-3.5 py-2.5">
              <Check className="w-4 h-4 flex-shrink-0" />
              <span>
                Target normalized: <code className="font-mono text-[#0F0F0F] font-semibold">{normalizedPreview}</code>
              </span>
            </div>
          )}

          {validationError && (
            <div className="flex items-center gap-2 text-xs text-[#FF0000] bg-[#FF0000]/10 border border-[#FF0000]/25 rounded-xl px-3.5 py-2.5">
              <AlertTriangle className="w-4 h-4 flex-shrink-0" />
              <span>{validationError}</span>
            </div>
          )}
        </div>

        {/* Scan Label */}
        <div className="space-y-2">
          <label htmlFor="scan-name" className="block text-sm font-semibold text-[#0F0F0F]">
            Assessment Label <span className="text-[#909090] font-normal">(optional)</span>
          </label>
          <input
            type="text"
            id="scan-name"
            value={scanName}
            onChange={(e) => setScanName(e.target.value)}
            placeholder="e.g. Production Release Assessment Q3"
            className={inputClass}
          />
        </div>

        {/* Environment & Profile */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div className="space-y-2">
            <label htmlFor="environment" className="block text-sm font-semibold text-[#0F0F0F]">
              Environment
            </label>
            <select
              id="environment"
              value={environment}
              onChange={(e) => setEnvironment(e.target.value)}
              className={inputClass}
            >
              <option value="Production">Production</option>
              <option value="Staging">Staging</option>
              <option value="QA">QA / Test</option>
              <option value="Development">Development</option>
            </select>
          </div>

          <div className="space-y-2">
            <label htmlFor="scan-profile" className="block text-sm font-semibold text-[#0F0F0F]">
              Scan Profile
            </label>
            <select
              id="scan-profile"
              value={scanProfile}
              onChange={(e) => setScanProfile(e.target.value)}
              className={inputClass}
            >
              <option value="basic">Full Suite (20 Checks · 4 Categories)</option>
            </select>
          </div>
        </div>

        {/* Category Scope Preview */}
        <div className="bg-[#FAFAFA] border border-[#E5E5E5] rounded-xl p-4 space-y-2.5">
          <div className="flex items-center justify-between text-xs">
            <span className="font-bold text-[#0F0F0F] uppercase tracking-wide">Included Security Scope</span>
            <span className="font-semibold text-[#065FD4]">20 Checks Registered</span>
          </div>
          <div className="grid grid-cols-2 gap-2 text-xs">
            <div className="bg-white border border-[#E5E5E5] rounded-lg p-2.5">
              <span className="font-bold text-[#FF0000]">Cat 1: Critical</span>
              <div className="text-[#606060] text-[11px] mt-0.5">8 Checks (SQLi, XSS, Auth)</div>
            </div>
            <div className="bg-white border border-[#E5E5E5] rounded-lg p-2.5">
              <span className="font-bold text-[#FB8C00]">Cat 2: Dangerous</span>
              <div className="text-[#606060] text-[11px] mt-0.5">7 Checks (Creds, CSRF, CORS)</div>
            </div>
            <div className="bg-white border border-[#E5E5E5] rounded-lg p-2.5">
              <span className="font-bold text-[#065FD4]">Cat 3: Best Practice</span>
              <div className="text-[#606060] text-[11px] mt-0.5">3 Checks (Headers, TLS, Frame)</div>
            </div>
            <div className="bg-white border border-[#E5E5E5] rounded-lg p-2.5">
              <span className="font-bold text-[#606060]">Cat 4: Info Gathering</span>
              <div className="text-[#606060] text-[11px] mt-0.5">2 Checks (Tech Stack, Leaks)</div>
            </div>
          </div>
        </div>

        {/* Authorization Banner */}
        <div className="rounded-xl bg-[#F2F2F2] border border-[#E5E5E5] p-4 space-y-3">
          <div className="flex gap-3">
            <Lock className="w-4 h-4 text-[#FF0000] flex-shrink-0 mt-0.5" />
            <p className="text-xs text-[#606060] leading-relaxed">
              <strong className="text-[#0F0F0F] font-semibold">Testing Authorization Required — </strong>
              WebSentry assessments are strictly read-oriented and non-destructive. You must have authorized rights or ownership of the target host.
            </p>
          </div>

          <label className="flex items-center gap-3 pt-3 border-t border-[#E5E5E5] cursor-pointer select-none">
            <input
              type="checkbox"
              id="auth-checkbox"
              checked={isAuthorized}
              onChange={(e) => setIsAuthorized(e.target.checked)}
              className="w-4 h-4 accent-[#FF0000] rounded cursor-pointer"
              required
            />
            <span className="text-xs font-semibold text-[#0F0F0F]">
              I certify that I possess explicit legal authorization to conduct a security scan on this target.
            </span>
          </label>
        </div>

        {serverError && (
          <div className="flex items-center gap-2 text-xs text-[#FF0000] bg-[#FF0000]/10 border border-[#FF0000]/25 rounded-xl px-4 py-2.5">
            <AlertTriangle className="w-4 h-4 flex-shrink-0" />
            <span>{serverError}</span>
          </div>
        )}

        {/* Action Buttons */}
        <div className="flex items-center justify-end gap-3 pt-4 border-t border-[#EEEEEE]">
          <button
            type="button"
            onClick={() => router.back()}
            className="btn-secondary text-sm px-5"
          >
            Cancel
          </button>
          <button
            type="submit"
            id="submit-scan-btn"
            disabled={isSubmitting || !normalizedPreview || !isAuthorized}
            className="btn-broadcast text-sm px-6 h-10 flex items-center gap-2 shadow-sm"
          >
            {isSubmitting ? (
              <>
                <span className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin"></span>
                <span>Initializing Assessment…</span>
              </>
            ) : (
              <>
                <span>Launch Assessment</span>
                <ArrowRight className="w-4 h-4" />
              </>
            )}
          </button>
        </div>
      </form>
    </div>
  );
}

export default function NewScanPage() {
  return (
    <Suspense fallback={<div className="max-w-2xl mx-auto p-12 text-sm text-[#606060] text-center">Loading…</div>}>
      <ScanConfigContent />
    </Suspense>
  );
}
