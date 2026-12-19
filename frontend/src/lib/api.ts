import type {
  LeakedKeyGuide,
  ProfileHealthReport,
  QuotaSummary,
  RepoOption,
  ScanReportResponse,
  ScanRecord,
  UserInfo,
} from "./types";

const API_BASE = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000").replace(/\/$/, "");

let cachedCsrfToken: string | null = null;

export class ApiError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export function setCsrfToken(token: string | null) {
  cachedCsrfToken = token;
}

async function apiFetch<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (!headers.has("Content-Type") && options.body) {
    headers.set("Content-Type", "application/json");
  }
  const method = (options.method || "GET").toUpperCase();
  if (method !== "GET" && method !== "HEAD" && cachedCsrfToken) {
    headers.set("X-CSRF-Token", cachedCsrfToken);
  }

  let resp: Response;
  try {
    resp = await fetch(`${API_BASE}${path}`, {
      ...options,
      headers,
      credentials: "include",
    });
  } catch {
    throw new ApiError("Unable to reach Code Doctor server. Please try again shortly.", 0);
  }

  if (!resp.ok) {
    let msg = `Request failed (${resp.status})`;
    if (resp.status === 429) {
      msg = "Rate limit reached. Please wait a moment and try again.";
    } else if (resp.status === 502 || resp.status === 503) {
      msg = "GitHub or an upstream service is temporarily unavailable. Please try again shortly.";
    }
    try {
      const err = await resp.json();
      if (typeof err.detail === "string") {
        msg = err.detail;
      } else if (err.detail && typeof err.detail.message === "string") {
        msg = err.detail.message;
      }
    } catch {
      // ignore JSON parse failure
    }
    if (resp.status === 401) {
      setCsrfToken(null);
    }
    throw new ApiError(msg, resp.status);
  }

  return resp.json() as Promise<T>;
}

export async function getGitHubLoginUrl(): Promise<{ authorize_url: string; state: string }> {
  return apiFetch("/api/auth/github/login");
}

export async function completeGitHubCallback(
  code: string,
  state: string
): Promise<{ user: UserInfo; csrf_token: string; quota: QuotaSummary }> {
  const data = await apiFetch<{ user: UserInfo; csrf_token: string; quota: QuotaSummary }>(
    "/api/auth/github/callback",
    {
      method: "POST",
      body: JSON.stringify({ code, state }),
    }
  );
  setCsrfToken(data.csrf_token);
  return data;
}

export async function fetchMe(): Promise<{ user: UserInfo; csrf_token: string; quota: QuotaSummary }> {
  const data = await apiFetch<{ user: UserInfo; csrf_token: string; quota: QuotaSummary }>("/api/auth/me");
  setCsrfToken(data.csrf_token);
  return data;
}

export async function logoutUser(): Promise<void> {
  await apiFetch("/api/auth/logout", { method: "POST" });
  setCsrfToken(null);
}

export async function fetchQuota(): Promise<QuotaSummary> {
  return apiFetch("/api/quota");
}

export async function listUserRepos(username: string): Promise<{ repos: RepoOption[] }> {
  return apiFetch(`/api/github/users/${encodeURIComponent(username)}/repos`);
}

export async function listOwnedRepos(): Promise<{ repos: RepoOption[] }> {
  return apiFetch("/api/github/owned-repos");
}

export async function startScan(
  repoUrl: string,
  forceRescan = false
): Promise<{ scan: ScanRecord; cached: boolean; quota: QuotaSummary }> {
  return apiFetch("/api/scans", {
    method: "POST",
    body: JSON.stringify({ repo_url: repoUrl, force_rescan: forceRescan }),
  });
}

export async function listScans(): Promise<{ scans: ScanRecord[] }> {
  return apiFetch("/api/scans");
}

export async function getScanReport(scanId: string): Promise<ScanReportResponse> {
  return apiFetch(`/api/scans/${encodeURIComponent(scanId)}`);
}

export async function submitNotABug(
  scanId: string,
  findingId: string,
  notABug: boolean,
  reason?: string
): Promise<{ ok: boolean }> {
  return apiFetch(
    `/api/scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(findingId)}/feedback`,
    {
      method: "POST",
      body: JSON.stringify({ not_a_bug: notABug, reason }),
    }
  );
}

export async function recheckPastedFix(
  scanId: string,
  findingId: string,
  language: "python" | "javascript" | "typescript",
  codeSnippet: string
): Promise<{
  scanner_available: boolean;
  still_detected: boolean;
  match_count: number;
  matches: Array<{ scanner: string; rule_id: string; message: string; line: number }>;
  note: string;
  quota: QuotaSummary;
}> {
  return apiFetch(
    `/api/scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(findingId)}/recheck`,
    {
      method: "POST",
      body: JSON.stringify({ language, code_snippet: codeSnippet }),
    }
  );
}

export async function getLeakedKeyGuide(): Promise<LeakedKeyGuide> {
  return apiFetch("/api/guides/leaked-key");
}

export async function createHealthReport(
  repoUrls: string[]
): Promise<{ report: ProfileHealthReport; quota: QuotaSummary }> {
  return apiFetch("/api/health-reports", {
    method: "POST",
    body: JSON.stringify({ repo_urls: repoUrls }),
  });
}

export async function listHealthReports(): Promise<{ reports: ProfileHealthReport[] }> {
  return apiFetch("/api/health-reports");
}
