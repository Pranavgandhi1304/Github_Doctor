"use client";

import React, { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { FolderGit2, Link2, Search, UserSearch } from "lucide-react";
import { Navbar } from "@/components/Navbar";
import { SakuraButton } from "@/components/SakuraButton";
import { ScanProgress } from "@/components/ScanProgress";
import {
  ApiError,
  fetchMe,
  getScanReport,
  listOwnedRepos,
  listUserRepos,
  logoutUser,
  startScan,
} from "@/lib/api";
import type { QuotaSummary, RepoOption, ScanRecord, UserInfo } from "@/lib/types";

export default function ScanPage() {
  const router = useRouter();
  const [user, setUser] = useState<UserInfo | null>(null);
  const [quota, setQuota] = useState<QuotaSummary | null>(null);
  const [repoUrl, setRepoUrl] = useState("");
  const [forceRescan, setForceRescan] = useState(false);
  const [ghUsername, setGhUsername] = useState("");
  const [repos, setRepos] = useState<RepoOption[]>([]);
  const [loadingRepos, setLoadingRepos] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [activeScan, setActiveScan] = useState<ScanRecord | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchMe()
      .then(async (res) => {
        setUser(res.user);
        setQuota(res.quota);
        setGhUsername(res.user.username);
        try {
          const owned = await listOwnedRepos();
          setRepos(owned.repos);
        } catch (err) {
          if (err instanceof ApiError && err.status === 401) {
            router.replace("/?reason=session_expired");
            return;
          }
          setError(err instanceof Error ? err.message : "Failed to load your repositories");
        }
      })
      .catch(() => {
        router.replace("/");
      });
  }, [router]);

  useEffect(() => {
    if (!activeScan) return;
    if (activeScan.status === "done") {
      router.push(`/scans/${activeScan.id}`);
      return;
    }
    if (activeScan.status === "failed") {
      return;
    }
    const timer = setInterval(async () => {
      try {
        const rep = await getScanReport(activeScan.id);
        setActiveScan(rep.scan);
        if (rep.scan.status === "done") {
          clearInterval(timer);
          router.push(`/scans/${rep.scan.id}`);
        } else if (rep.scan.status === "failed") {
          clearInterval(timer);
          const me = await fetchMe();
          setQuota(me.quota);
        }
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          clearInterval(timer);
          router.replace("/?reason=session_expired");
        }
        // retry on next tick for transient errors
      }
    }, 2000);
    return () => clearInterval(timer);
  }, [activeScan, router]);

  const handleStartScan = async (urlToScan: string) => {
    setError(null);
    setSubmitting(true);
    try {
      const res = await startScan(urlToScan, forceRescan);
      setQuota(res.quota);
      setActiveScan(res.scan);
      if (res.cached || res.scan.status === "done") {
        router.push(`/scans/${res.scan.id}`);
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        router.replace("/?reason=session_expired");
        return;
      }
      setError(err instanceof Error ? err.message : "Failed to start scan");
    } finally {
      setSubmitting(false);
    }
  };

  const handleLookupUsername = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ghUsername.trim()) return;
    setError(null);
    setLoadingRepos(true);
    try {
      const res = await listUserRepos(ghUsername.trim());
      setRepos(res.repos);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        router.replace("/?reason=session_expired");
        return;
      }
      setError(err instanceof Error ? err.message : "Failed to load repositories");
    } finally {
      setLoadingRepos(false);
    }
  };

  const handleLogout = async () => {
    await logoutUser();
    router.replace("/");
  };

  return (
    <>
      <Navbar user={user} quota={quota} onLogout={handleLogout} />
      <main className="flex-1 max-w-5xl mx-auto w-full px-4 py-8 space-y-6">
        <div className="space-y-1">
          <h1 className="font-display text-3xl font-bold">Scan a GitHub Repository</h1>
          <p className="text-sm" style={{ color: "var(--text-muted)" }}>
            Supports public Python, JavaScript, and TypeScript repositories on github.com. Up to 5 scans per rolling 5 hours.
          </p>
        </div>

        {activeScan && (
          <ScanProgress status={activeScan.status} errorMessage={activeScan.error_message} />
        )}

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
          <div className="flex items-center gap-2">
            <Link2 className="w-5 h-5" style={{ color: "var(--accent)" }} />
            <h2 className="font-display text-xl font-semibold">Paste Repository Link</h2>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              handleStartScan(repoUrl);
            }}
            className="flex flex-col sm:flex-row gap-3"
          >
            <input
              type="url"
              required
              value={repoUrl}
              onChange={(e) => setRepoUrl(e.target.value)}
              placeholder="https://github.com/owner/repository"
              className="flex-1 rounded-xl px-4 py-2.5 text-sm sakura-surface focus:outline-none"
            />
            <SakuraButton type="submit" disabled={submitting || !repoUrl.trim()}>
              <Search className="w-4 h-4" />
              {submitting ? "Queueing..." : "Scan Repository"}
            </SakuraButton>
          </form>

          <label className="inline-flex items-center gap-2 text-xs cursor-pointer" style={{ color: "var(--text-muted)" }}>
            <input
              type="checkbox"
              checked={forceRescan}
              onChange={(e) => setForceRescan(e.target.checked)}
            />
            Force whole-repository re-scan (bypasses commit cache and uses 1 scan slot)
          </label>
        </section>

        <section className="sakura-surface rounded-2xl p-6 space-y-4">
          <div className="flex items-center gap-2">
            <UserSearch className="w-5 h-5" style={{ color: "var(--accent)" }} />
            <h2 className="font-display text-xl font-semibold">Or Pick by GitHub Username</h2>
          </div>

          <form onSubmit={handleLookupUsername} className="flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              value={ghUsername}
              onChange={(e) => setGhUsername(e.target.value)}
              placeholder="GitHub username (e.g. octocat)"
              className="flex-1 rounded-xl px-4 py-2.5 text-sm sakura-surface focus:outline-none"
            />
            <SakuraButton type="submit" variant="outline" disabled={loadingRepos}>
              {loadingRepos ? "Loading..." : "Fetch Repositories"}
            </SakuraButton>
          </form>

          {repos.length > 0 && (
            <div className="grid sm:grid-cols-2 gap-3 pt-2">
              {repos.map((r) => (
                <div
                  key={r.full_name}
                  className="rounded-xl p-4 border flex items-start justify-between gap-3"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <div className="min-w-0 space-y-1">
                    <p className="font-semibold text-sm truncate flex items-center gap-1.5">
                      <FolderGit2 className="w-4 h-4 shrink-0" style={{ color: "var(--accent)" }} />
                      {r.full_name}
                    </p>
                    {r.description && (
                      <p className="text-xs line-clamp-2" style={{ color: "var(--text-muted)" }}>
                        {r.description}
                      </p>
                    )}
                    <p className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                      {r.language || "Mixed"} · {Math.max(1, Math.round(r.size_kb / 1024))} MB
                    </p>
                  </div>
                  <SakuraButton
                    type="button"
                    className="text-xs px-3 py-1.5 shrink-0"
                    disabled={submitting}
                    onClick={() => handleStartScan(r.html_url)}
                  >
                    Scan
                  </SakuraButton>
                </div>
              ))}
            </div>
          )}
        </section>
      </main>
    </>
  );
}
