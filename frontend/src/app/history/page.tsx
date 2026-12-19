"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ArrowRight, History as HistoryIcon } from "lucide-react";
import { Navbar } from "@/components/Navbar";
import { ApiError, fetchMe, listScans, logoutUser } from "@/lib/api";
import type { QuotaSummary, ScanRecord, UserInfo } from "@/lib/types";

export default function HistoryPage() {
  const router = useRouter();
  const [user, setUser] = useState<UserInfo | null>(null);
  const [quota, setQuota] = useState<QuotaSummary | null>(null);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetchMe()
      .then(async (res) => {
        setUser(res.user);
        setQuota(res.quota);
        const list = await listScans();
        setScans(list.scans);
      })
      .catch((err) => {
        if (err instanceof ApiError && err.status === 401) {
          router.replace("/?reason=session_expired");
          return;
        }
        router.replace("/");
      })
      .finally(() => setLoading(false));
  }, [router]);

  const handleLogout = async () => {
    await logoutUser();
    router.replace("/");
  };

  return (
    <>
      <Navbar user={user} quota={quota} onLogout={handleLogout} />
      <main className="flex-1 max-w-5xl mx-auto w-full px-4 py-8 space-y-6">
        <div className="flex items-center justify-between gap-4">
          <div>
            <h1 className="font-display text-3xl font-bold flex items-center gap-2.5">
              <HistoryIcon className="w-7 h-7" style={{ color: "var(--accent)" }} />
              Scan History
            </h1>
            <p className="text-sm mt-1" style={{ color: "var(--text-muted)" }}>
              Reopening saved or cached reports never counts against your 5-per-5h scan quota.
            </p>
          </div>
          <Link href="/scan" className="sakura-btn px-4 py-2 rounded-xl text-sm font-semibold">
            New Scan
          </Link>
        </div>

        {loading ? (
          <p className="text-sm" style={{ color: "var(--text-muted)" }}>
            Loading scan history...
          </p>
        ) : scans.length === 0 ? (
          <div className="sakura-surface rounded-2xl p-8 text-center space-y-2">
            <h2 className="font-display text-xl font-semibold">No Scans Yet</h2>
            <p className="text-sm" style={{ color: "var(--text-muted)" }}>
              Start your first scan to inspect bugs, security issues, and learning hints.
            </p>
          </div>
        ) : (
          <div className="space-y-3">
            {scans.map((s) => (
              <Link
                key={s.id}
                href={`/scans/${s.id}`}
                className="sakura-surface rounded-2xl p-4 flex flex-wrap items-center justify-between gap-4 hover:opacity-95 transition-opacity block"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold">{s.repo_full_name}</span>
                    <span className="text-xs px-2 py-0.5 rounded-full sakura-surface uppercase">
                      {s.status}
                    </span>
                    {s.is_cached_hit && (
                      <span className="text-[11px] px-2 py-0.5 rounded-full sakura-surface">
                        Cached
                      </span>
                    )}
                  </div>
                  <p className="text-xs" style={{ color: "var(--text-muted)" }}>
                    {new Date(s.created_at).toLocaleString()} · Commit{" "}
                    {s.commit_sha ? s.commit_sha.slice(0, 8) : "pending"}
                  </p>
                </div>

                <div className="flex items-center gap-3 text-xs font-bold">
                  <span style={{ color: "var(--sev-critical)" }}>C: {s.summary_counts?.critical ?? 0}</span>
                  <span style={{ color: "var(--sev-high)" }}>H: {s.summary_counts?.high ?? 0}</span>
                  <span style={{ color: "var(--sev-medium)" }}>M: {s.summary_counts?.medium ?? 0}</span>
                  <span style={{ color: "var(--sev-low)" }}>L: {s.summary_counts?.low ?? 0}</span>
                  <ArrowRight className="w-4 h-4 ml-1" style={{ color: "var(--accent)" }} />
                </div>
              </Link>
            ))}
          </div>
        )}
      </main>
    </>
  );
}
