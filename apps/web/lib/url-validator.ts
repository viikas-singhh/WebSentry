/**
 * Target URL normalization and validation utility for SECORA.
 */

export interface UrlValidationResult {
  isValid: boolean;
  error?: string;
  normalizedUrl?: string;
  hostname?: string;
  scheme?: string;
}

export function validateAndNormalizeTargetUrl(rawUrl: string): UrlValidationResult {
  if (!rawUrl || typeof rawUrl !== "string") {
    return { isValid: false, error: "Target URL cannot be empty." };
  }

  const trimmed = rawUrl.trim();
  let urlObj: URL;

  try {
    // If no scheme was typed, default to https:// for convenience
    const toParse = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    urlObj = new URL(toParse);
  } catch {
    return { isValid: false, error: "Malformed URL syntax." };
  }

  const scheme = urlObj.protocol.replace(":", "").toLowerCase();
  if (scheme !== "http" && scheme !== "https") {
    return { isValid: false, error: `Unsupported protocol '${scheme}://'. Only HTTP and HTTPS are allowed.` };
  }

  const hostname = urlObj.hostname.toLowerCase();
  if (!hostname || hostname.includes(" ") || hostname.includes("..")) {
    return { isValid: false, error: "Invalid domain or hostname format." };
  }

  // Basic check against local address bypasses
  const isLocalhost =
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname === "127.0.0.1" ||
    hostname === "::1" ||
    hostname.startsWith("10.") ||
    hostname.startsWith("192.168.");

  const allowLocal = process.env.SECORA_ALLOW_PRIVATE_TARGETS === "true";

  if (isLocalhost && !allowLocal) {
    return {
      isValid: false,
      error: "Localhost and private network addresses are prohibited for security assessment.",
    };
  }

  // Port filtering
  if (urlObj.port) {
    const portNum = parseInt(urlObj.port, 10);
    const allowedPorts = [80, 443, 8080, 8000, 3000, 5000, 8443];
    if (!allowedPorts.includes(portNum)) {
      return { isValid: false, error: `Port ${portNum} is outside the allowed scan scope.` };
    }
  }

  // Normalization
  let portSuffix = "";
  if (urlObj.port) {
    const p = parseInt(urlObj.port, 10);
    if ((scheme === "https" && p !== 443) || (scheme === "http" && p !== 80)) {
      portSuffix = `:${p}`;
    }
  }

  const path = urlObj.pathname || "/";
  const normalizedUrl = `${scheme}://${hostname}${portSuffix}${path}${urlObj.search}`;

  return {
    isValid: true,
    normalizedUrl,
    hostname,
    scheme,
  };
}
