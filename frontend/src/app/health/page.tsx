"use client";

import React, { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Activity, CheckSquare, Loader2, TrendingDown } from "lucide-react";
import { Navbar } from "@/components/Navbar";
import { SakuraButton } from "@/components/SakuraButton";
import {
  ApiError,
  createHealthReport,
  fetchMe,
  listHealthReports,
  listOwnedRepos,
  logoutUser,
} from "@/lib/api";
import type { ProfileHealthReport, QuotaSummary, RepoOption, UserInfo } from "@/lib/types";

export default function ProfileHealthPage() {
  const router = useRouter();
  const [user, setUser] = useState<UserInfo | null>(null);
  const [quota, setQuota] = useState<QuotaSummary | null>(null);
  const [ownedRepos, setOwnedRepos] = useState<RepoOption[]>([]);
  const [selectedUrls, setSelectedUrls] = useState<string[]>([]);
  const [reports, setReports] = useState<ProfileHealthReport[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadHealthData = async () => {
    const [owned, reps] = await Promise.all([listOwnedRepos(), listHealthReports()]);
    setOwnedRepos(owned.repos);
    setReports(reps.reports);
  };

  useEffect(() => {
    fetchMe()
      .then((res) => {
        setUser(res.user);
        setQuota(res.quota);
        return loadHealthData();
      })
      .catch((err) => {
        if (err instanceof ApiError && err.status === 401) {
          router.replace("/?reason=session_expired");
          return;
        }
        router.replace("/");
      });
  }, [router]);

  // Poll while any health report is running
  useEffect(() => {
    const active = reports.some((r) => r.status === "queued" || r.status === "running");
    if (!active) return;
    const timer = setInterval(async () => {
      try {
        const reps = await listHealthReports();
        setReports(reps.reports);
        const me = await fetchMe();
        setQuota(me.quota);
      } catch {
        // ignore transient error
      }
    }, 3000);
    return () => clearInterval(timer);
  }, [reports]);

  const maxSelectable = Math.max(0, Math.min(5, quota?.scans.remaining ?? 5));

  const toggleRepo = (url: string) => {
    setSelectedUrls((prev) => {
      if (prev.includes(url)) return prev.filter((u) => u !== url);
      if (prev.length >= maxSelectable) return prev;
      return [...prev, url];
    });
  };

  const handleStartHealthScan = async () => {
    if (selectedUrls.length === 0) return;
    setError(null);
    setSubmitting(true);
    try {
      const res = await createHealthReport(selectedUrls);
      setQuota(res.quota);
      setSelectedUrls([]);
      const reps = await listHealthReports();
      setReports(reps.reports);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        router.replace("/?reason=session_expired");
        return;
      }
      setError(err instanceof Error ? err.message : "Failed to start Profile Health scan");
    } finally {
      setSubmitting(false);
    }
  };

  const handleLogout = async () => {
    await logoutUser();
    router.replace("/");
  };

  const latestDone = reports.find((r) => r.status === "done");

  return (
    <>
      <Navbar user={user} quota={quota} onLogout={handleLogout} />
      <main className="flex-1 max-w-6xl mx-auto w-full px-4 py-8 space-y-6">
        <div className="space-y-1">
          <h1 className="font-display text-3xl font-bold flex items-center gap-2.5">
            <Activity className="w-7 h-7" style={{ color: "var(--accent)" }} />
            Profile Health Report
          </h1>
          <p className="text-sm" style={{ color: "var(--text-muted)" }}>
            Select up to 5 repositories you own. Code Doctor scans them one at a time within your scan quota and
            highlights repeated mistakes and progress over time.
          </p>
        </div>

        {error && (
          <div
            className="rounded-xl p-3.5 text-sm border"
            style={{
              backgroundColor: "var(--sev-critical-bg)",
              borderColor: "var(--sev-critical)",
            }}
          >
            {error}
          </div>
        )}

        <section className="sakura-surface rounded-2xl p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="font-display text-xl font-semibold">
              Select Your Public Owned Repositories ({selectedUrls.length}/{maxSelectable} allowed by quota)
            </h2>
            <SakuraButton
              type="button"
              disabled={submitting || selectedUrls.length === 0}
              onClick={handleStartHealthScan}
            >
              {submitting ? <Loader2 className="w-4 h-4 animate-spin" /> : <CheckSquare className="w-4 h-4" />}
              Run Sequential Health Scan
            </SakuraButton>
          </div>

          <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
            {ownedRepos.map((repo) => {
              const checked = selectedUrls.includes(repo.html_url);
              return (
                <button
                  key={repo.full_name}
                  type="button"
                  onClick={() => toggleRepo(repo.html_url)}
                  className="text-left rounded-xl p-3.5 border cursor-pointer transition-colors"
                  style={{
                    backgroundColor: checked ? "var(--bg-surface-elevated)" : "transparent",
                    borderColor: checked ? "var(--accent)" : "var(--border-subtle)",
                  }}
                >
                  <p className="font-semibold text-sm truncate">{repo.full_name}</p>
                  <p className="text-xs mt-0.5" style={{ color: "var(--text-muted)" }}>
                    {repo.language || "Mixed"} · {Math.max(1, Math.round(repo.size_kb / 1024))} MB
                  </p>
                </button>
              );
            })}
          </div>
        </section>

        {reports.length > 0 && (
          <section className="space-y-3">
            <h2 className="font-display text-xl font-semibold">Health Runs</h2>
            {reports.map((rep) => (
              <div key={rep.id} className="sakura-surface rounded-2xl p-4 flex items-center justify-between gap-4">
                <div>
                  <p className="font-semibold text-sm">
                    Batch of {rep.total_repos} repository(s) ·{" "}
                    <span className="uppercase" style={{ color: "var(--accent)" }}>
                      {rep.status}
                    </span>
                  </p>
                  <p className="text-xs mt-0.5" style={{ color: "var(--text-muted)" }}>
                    Progress: {rep.completed_repos} / {rep.total_repos} completed
                  </p>
                </div>
              </div>
            ))}
          </section>
        )}

        {latestDone?.aggregate_summary && (
          <section className="grid md:grid-cols-2 gap-6">
            <div className="sakura-surface rounded-2xl p-6 space-y-4">
              <h2 className="font-display text-xl font-semibold">Repeated Mistakes</h2>
              {latestDone.aggregate_summary.repeated_mistakes &&
              latestDone.aggregate_summary.repeated_mistakes.length > 0 ? (
                <ul className="space-y-2">
                  {latestDone.aggregate_summary.repeated_mistakes.map((item) => (
                    <li
                      key={item.category}
                      className="flex items-center justify-between text-sm rounded-xl px-3.5 py-2 border"
                      style={{ borderColor: "var(--border-subtle)" }}
                    >
                      <span className="font-medium">{item.category.replace(/_/g, " ")}</span>
                      <span className="font-bold" style={{ color: "var(--accent)" }}>
                        {item.count}x
                      </span>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-sm" style={{ color: "var(--text-muted)" }}>
                  No repeated mistakes found in this batch.
                </p>
              )}
            </div>

            <div className="sakura-surface rounded-2xl p-6 space-y-4">
              <h2 className="font-display text-xl font-semibold flex items-center gap-2">
                <TrendingDown className="w-5 h-5" style={{ color: "var(--accent)" }} />
                Progress Over Time
              </h2>
              {latestDone.aggregate_summary.progress_over_time &&
              latestDone.aggregate_summary.progress_over_time.length > 0 ? (
                <div className="space-y-2">
                  {latestDone.aggregate_summary.progress_over_time.map((pt, idx) => (
                    <div
                      key={idx}
                      className="flex items-center justify-between text-xs rounded-xl px-3.5 py-2 border"
                      style={{ borderColor: "var(--border-subtle)" }}
                    >
                      <span className="font-medium truncate max-w-[55%]">{pt.repo}</span>
                      <span>Total: {pt.total_issues}</span>
                      <span style={{ color: "var(--sev-critical)" }}>Crit: {pt.critical}</span>
                      <span style={{ color: "var(--sev-high)" }}>High: {pt.high}</span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-sm" style={{ color: "var(--text-muted)" }}>
                  Scan more commits over time to see your improvement trend.
                </p>
              )}
            </div>
          </section>
        )}
      </main>
    </>
  );
}
