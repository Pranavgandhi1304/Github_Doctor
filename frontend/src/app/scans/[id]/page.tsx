"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import { useParams, useRouter } from "next/navigation";
import {
  AlertOctagon,
  AlertTriangle,
  Filter,
  GraduationCap,
  Info,
  Lock,
  ShieldAlert,
} from "lucide-react";
import { FindingCard } from "@/components/FindingCard";
import { LeakedKeyGuideModal } from "@/components/LeakedKeyGuide";
import { Navbar } from "@/components/Navbar";
import { ProofOfBugModal } from "@/components/ProofOfBugModal";
import { ScanProgress } from "@/components/ScanProgress";
import { ApiError, fetchMe, getScanReport, logoutUser } from "@/lib/api";
import type {
  ProofOfBug,
  QuotaSummary,
  ScanReportResponse,
  Severity,
  UserInfo,
} from "@/lib/types";

export default function ScanReportPage() {
  const params = useParams<{ id: string }>();
  const router = useRouter();
  const scanId = params.id;

  const [user, setUser] = useState<UserInfo | null>(null);
  const [quota, setQuota] = useState<QuotaSummary | null>(null);
  const [report, setReport] = useState<ScanReportResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [severityFilter, setSeverityFilter] = useState<"all" | Severity>("all");
  const [scannerFilter, setScannerFilter] = useState<string>("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [learningMode, setLearningMode] = useState(true);

  const [activeProof, setActiveProof] = useState<ProofOfBug | null>(null);
  const [showLeakedGuide, setShowLeakedGuide] = useState(false);

  const loadReport = useCallback(async () => {
    try {
      const data = await getScanReport(scanId);
      setReport(data);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        router.replace("/?reason=session_expired");
        return;
      }
      setError(err instanceof Error ? err.message : "Failed to load scan report");
    }
  }, [scanId, router]);

  useEffect(() => {
    fetchMe()
      .then((res) => {
        setUser(res.user);
        setQuota(res.quota);
        loadReport();
      })
      .catch(() => router.replace("/"));
  }, [router, loadReport]);

  useEffect(() => {
    if (!report) return;
    const status = report.scan.status;
    if (status === "done" || status === "failed") return;
    const timer = setInterval(loadReport, 2500);
    return () => clearInterval(timer);
  }, [report, loadReport]);

  const filteredFindings = useMemo(() => {
    if (!report) return [];
    return report.findings.filter((f) => {
      if (severityFilter !== "all" && f.severity !== severityFilter) return false;
      if (scannerFilter !== "all" && !f.scanners.includes(scannerFilter)) return false;
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        const hay = `${f.file_path} ${f.title} ${f.category} ${f.explanation}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [report, severityFilter, scannerFilter, searchQuery]);

  const handleFeedbackChange = (findingId: string, notABug: boolean) => {
    setReport((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        findings: prev.findings.map((f) =>
          f.id === findingId ? { ...f, not_a_bug: notABug } : f
        ),
      };
    });
  };

  const handleLogout = async () => {
    await logoutUser();
    router.replace("/");
  };

  const summary = report?.scan.summary_counts || { critical: 0, high: 0, medium: 0, low: 0 };

  return (
    <>
      <Navbar user={user} quota={quota} onLogout={handleLogout} />
      <main className="flex-1 max-w-6xl mx-auto w-full px-4 py-8 space-y-6">
        {error && (
          <div
            className="rounded-xl p-4 border text-sm"
            style={{
              backgroundColor: "var(--sev-critical-bg)",
              borderColor: "var(--sev-critical)",
            }}
          >
            {error}
          </div>
        )}

        {report && (
          <>
            <header className="sakura-surface rounded-2xl p-6 space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <h1 className="font-display text-2xl sm:text-3xl font-bold">
                      {report.scan.repo_full_name}
                    </h1>
                    {report.scan.is_cached_hit && (
                      <span className="text-xs px-2.5 py-0.5 rounded-full sakura-surface">
                        Cached by Commit (0 quota used)
                      </span>
                    )}
                  </div>
                  <p className="text-xs font-mono-code" style={{ color: "var(--text-muted)" }}>
                    Commit: {report.scan.commit_sha ? report.scan.commit_sha.slice(0, 10) : "pending"} · Rules{" "}
                    {report.scan.rules_version}
                  </p>
                </div>

                <label className="sakura-surface rounded-xl px-4 py-2.5 inline-flex items-center gap-2.5 cursor-pointer text-sm font-medium">
                  <GraduationCap className="w-4 h-4" style={{ color: "var(--accent)" }} />
                  <span>Learning Mode</span>
                  <input
                    type="checkbox"
                    checked={learningMode}
                    onChange={(e) => setLearningMode(e.target.checked)}
                  />
                </label>
              </div>

              <ScanProgress status={report.scan.status} errorMessage={report.scan.error_message} />

              {/* Fixed Severity Summary Cards */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1">
                {(
                  [
                    { key: "critical", label: "Critical", color: "var(--sev-critical)", bg: "var(--sev-critical-bg)", Icon: AlertOctagon },
                    { key: "high", label: "High", color: "var(--sev-high)", bg: "var(--sev-high-bg)", Icon: ShieldAlert },
                    { key: "medium", label: "Medium", color: "var(--sev-medium)", bg: "var(--sev-medium-bg)", Icon: AlertTriangle },
                    { key: "low", label: "Low", color: "var(--sev-low)", bg: "var(--sev-low-bg)", Icon: Info },
                  ] as const
                ).map(({ key, label, color, bg, Icon }) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setSeverityFilter((cur) => (cur === key ? "all" : key))}
                    className="rounded-xl p-3.5 text-left border cursor-pointer transition-transform hover:-translate-y-0.5"
                    style={{
                      backgroundColor: bg,
                      borderColor: severityFilter === key ? color : "transparent",
                    }}
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-bold uppercase" style={{ color }}>
                        {label}
                      </span>
                      <span style={{ color }}>
                        <Icon className="w-4 h-4" />
                      </span>
                    </div>
                    <p className="font-display text-2xl font-bold mt-1">{summary[key] ?? 0}</p>
                  </button>
                ))}
              </div>
            </header>

            {report.dependency_scan_notice && (
              <div className="sakura-surface rounded-2xl p-4 flex items-start gap-3 border border-amber-500/40">
                <AlertTriangle className="w-5 h-5 shrink-0 mt-0.5 text-amber-400" />
                <div className="text-sm">
                  <p className="font-semibold">Dependency Scan Unavailable</p>
                  <p style={{ color: "var(--text-muted)" }}>{report.dependency_scan_notice}</p>
                </div>
              </div>
            )}

            {report.security_access_notice && (
              <div className="sakura-surface rounded-2xl p-4 flex items-start gap-3 border border-amber-500/40">
                <Lock className="w-5 h-5 shrink-0 mt-0.5 text-amber-400" />
                <div className="text-sm">
                  <p className="font-semibold">Security Findings Restricted</p>
                  <p style={{ color: "var(--text-muted)" }}>{report.security_access_notice}</p>
                </div>
              </div>
            )}

            {/* Filters */}
            <div className="sakura-surface rounded-2xl p-4 flex flex-wrap items-center gap-3">
              <Filter className="w-4 h-4" style={{ color: "var(--accent)" }} />
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value as "all" | Severity)}
                className="text-sm rounded-xl px-3 py-1.5 sakura-surface"
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>

              <select
                value={scannerFilter}
                onChange={(e) => setScannerFilter(e.target.value)}
                className="text-sm rounded-xl px-3 py-1.5 sakura-surface"
              >
                <option value="all">All Scanners</option>
                <option value="semgrep">Semgrep</option>
                <option value="gitleaks">Gitleaks</option>
                <option value="osv-scanner">OSV-Scanner</option>
              </select>

              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter by file path or keyword..."
                className="flex-1 min-w-[200px] text-sm rounded-xl px-3 py-1.5 sakura-surface focus:outline-none"
              />
            </div>

            {/* Findings List */}
            {report.scan.status === "done" && filteredFindings.length === 0 ? (
              <div className="sakura-surface rounded-2xl p-8 text-center space-y-2">
                <h2 className="font-display text-xl font-semibold">No Matching Findings Displayed</h2>
                <p className="text-sm" style={{ color: "var(--text-muted)" }}>
                  {report.findings.length === 0
                    ? "The enabled scanners found no issues in the scanned files."
                    : "Try clearing your severity or keyword filters."}
                </p>
              </div>
            ) : (
              <div className="space-y-4">
                {filteredFindings.map((finding) => (
                  <FindingCard
                    key={finding.id}
                    finding={finding}
                    scanId={scanId}
                    learningMode={learningMode}
                    onFeedbackChange={handleFeedbackChange}
                    onOpenProof={setActiveProof}
                    onOpenLeakedGuide={() => setShowLeakedGuide(true)}
                    onQuotaUpdate={setQuota}
                  />
                ))}
              </div>
            )}

            <footer className="text-xs text-center py-4" style={{ color: "var(--text-muted)" }}>
              {report.disclaimer}
            </footer>
          </>
        )}
      </main>

      {activeProof && <ProofOfBugModal proof={activeProof} onClose={() => setActiveProof(null)} />}
      {showLeakedGuide && <LeakedKeyGuideModal onClose={() => setShowLeakedGuide(false)} />}
    </>
  );
}
