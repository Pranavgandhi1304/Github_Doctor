export type Severity = "critical" | "high" | "medium" | "low";

export type ScanStatus =
  | "queued"
  | "cloning"
  | "scanning"
  | "analysing"
  | "done"
  | "failed";

export interface UserInfo {
  user_id: string;
  github_user_id: number;
  username: string;
  avatar_url?: string | null;
  scopes: string;
}

export interface QuotaBucket {
  remaining: number;
  limit: number;
  used: number;
  next_slot_at: string | null;
  retry_after_seconds: number;
}

export interface QuotaSummary {
  scans: QuotaBucket;
  rechecks: QuotaBucket;
}

export interface RepoOption {
  full_name: string;
  name: string;
  html_url: string;
  description?: string | null;
  language?: string | null;
  size_kb: number;
  private: boolean;
  updated_at?: string | null;
}

export interface ProofOfBug {
  category: string;
  title: string;
  vulnerable_code: string;
  attack_input: string;
  why_it_fails: string;
  fixed_code: string;
  how_fix_helps: string;
}

export interface Finding {
  id: string;
  scan_id: string;
  fingerprint: string;
  scanners: string[];
  category: string;
  is_security: boolean;
  rule_id: string;
  severity: Severity;
  scanner_severity: Severity;
  file_path: string;
  start_line: number;
  end_line: number;
  snippet: string;
  redacted_secret_preview?: string | null;
  cwe?: string | null;
  title: string;
  scanner_message: string;
  ai_status: string;
  is_real_bug?: boolean | null;
  confidence?: number | null;
  explanation: string;
  impact?: string | null;
  hint?: string | null;
  suggested_fix?: string | null;
  not_a_bug: boolean;
  not_a_bug_reason?: string | null;
  recheck_count: number;
  last_recheck_still_detected?: boolean | null;
  proof_of_bug?: ProofOfBug | null;
  has_leaked_key_guide: boolean;
}

export interface ScanRecord {
  id: string;
  user_id: string;
  github_user_id: number;
  repo_full_name: string;
  repo_url: string;
  commit_sha?: string | null;
  status: ScanStatus;
  error_message?: string | null;
  dependency_scan_status?: "ok" | "unavailable" | string;
  dependency_scan_error?: string | null;
  has_security_access: boolean;
  is_cached_hit: boolean;
  rules_version: string;
  summary_counts: Record<Severity, number>;
  created_at: string;
  completed_at?: string | null;
}

export interface ScanReportResponse {
  scan: ScanRecord;
  findings: Finding[];
  security_findings_redacted_count: number;
  security_access_notice?: string | null;
  dependency_scan_notice?: string | null;
  disclaimer: string;
}

export interface LeakedKeyStep {
  step: number;
  title: string;
  details: string;
  commands?: string[];
}

export interface LeakedKeyGuide {
  title: string;
  warning: string;
  steps: LeakedKeyStep[];
}

export interface ProfileHealthReport {
  id: string;
  status: string;
  total_repos: number;
  completed_repos: number;
  repo_list: Array<{ scan_id: string; full_name: string; html_url: string; cached?: boolean }>;
  aggregate_summary?: {
    severity_counts?: Record<Severity, number>;
    repeated_mistakes?: Array<{ category: string; count: number }>;
    progress_over_time?: Array<{
      date: string;
      repo: string;
      total_issues: number;
      critical: number;
      high: number;
    }>;
    disclaimer?: string;
  };
  created_at?: string;
  completed_at?: string;
}
