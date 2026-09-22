/**
 * REST client for communicating with Python FastAPI Scanner Service.
 */

const SCANNER_API_URL = process.env.SCANNER_API_URL || "http://127.0.0.1:8000";

export interface ScannerCheckProgress {
  check_id: string;
  name: string;
  category: string;
  status: "PASS" | "FAIL" | "WARNING" | "ERROR" | "SKIPPED";
  execution_time_ms: number;
}

export interface ScannerStatusResponse {
  scan_id: string;
  target_url: string;
  status: "QUEUED" | "RUNNING" | "COMPLETED" | "COMPLETED_WITH_ERRORS" | "FAILED";
  current_check?: string | null;
  completed_checks: number;
  total_checks: number;
  started_at?: string | null;
  completed_at?: string | null;
  error_message?: string | null;
  checks: ScannerCheckProgress[];
}

export interface ScannerFinding {
  id?: string;
  check_id: string;
  title: string;
  category: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFORMATIONAL";
  confidence: "HIGH" | "MEDIUM" | "LOW";
  status?: string;
  affected_url: string;
  description: string;
  impact: string;
  evidence: string;
  remediation: string;
  references: string[];
}

export interface ScannerCheckResult {
  check_id: string;
  name: string;
  category: string;
  status: "PASS" | "FAIL" | "WARNING" | "ERROR" | "SKIPPED";
  severity?: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFORMATIONAL" | null;
  confidence?: "HIGH" | "MEDIUM" | "LOW" | null;
  affected_url: string;
  summary: string;
  evidence?: string | null;
  remediation?: string | null;
  references: string[];
  findings: ScannerFinding[];
  execution_time_ms: number;
  error_message?: string | null;
}

export interface ScannerResultsResponse {
  scan_id: string;
  target_url: string;
  status: "QUEUED" | "RUNNING" | "COMPLETED" | "COMPLETED_WITH_ERRORS" | "FAILED";
  scan_profile: string;
  environment: string;
  started_at?: string | null;
  completed_at?: string | null;
  duration_seconds: number;
  total_checks: number;
  passed: number;
  failed: number;
  warnings: number;
  errors: number;
  severity_summary: Record<string, number>;
  category_summary: Record<string, number>;
  check_results: ScannerCheckResult[];
  findings: ScannerFinding[];
  error_message?: string | null;
}

export async function triggerScannerStart(params: {
  scanId: string;
  targetUrl: string;
  scanProfile?: string;
  environment?: string;
  allowPrivate?: boolean;
}): Promise<{ scan_id: string; status: string; message: string }> {
  try {
    const res = await fetch(`${SCANNER_API_URL}/scan/start`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        scan_id: params.scanId,
        target_url: params.targetUrl,
        scan_profile: params.scanProfile || "basic",
        environment: params.environment || "Production",
        allow_private: params.allowPrivate ?? false,
      }),
    });

    if (!res.ok) {
      const errorText = await res.text();
      throw new Error(`Scanner returned HTTP ${res.status}: ${errorText}`);
    }

    return await res.json();
  } catch (err: any) {
    throw new Error(`Failed to communicate with Scanner service (${SCANNER_API_URL}): ${err.message}`);
  }
}

export async function fetchScannerStatus(scanId: string): Promise<ScannerStatusResponse | null> {
  try {
    const res = await fetch(`${SCANNER_API_URL}/scan/${scanId}/status`, {
      cache: "no-store",
    });

    if (res.status === 404) return null;
    if (!res.ok) {
      throw new Error(`Scanner returned HTTP ${res.status}`);
    }

    return await res.json();
  } catch (err: any) {
    console.error(`Error fetching scanner status for ${scanId}:`, err.message);
    return null;
  }
}

export async function fetchScannerResults(scanId: string): Promise<ScannerResultsResponse | null> {
  try {
    const res = await fetch(`${SCANNER_API_URL}/scan/${scanId}/results`, {
      cache: "no-store",
    });

    if (res.status === 404) return null;
    if (!res.ok) {
      throw new Error(`Scanner returned HTTP ${res.status}`);
    }

    return await res.json();
  } catch (err: any) {
    console.error(`Error fetching scanner results for ${scanId}:`, err.message);
    return null;
  }
}
