"use client";

import React, { Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { BookOpen, Github, KeyRound, Lock, ShieldCheck, Sparkles } from "lucide-react";
import { Navbar } from "@/components/Navbar";
import { SakuraButton } from "@/components/SakuraButton";
import { fetchMe, getGitHubLoginUrl, logoutUser } from "@/lib/api";
import type { QuotaSummary, UserInfo } from "@/lib/types";

function SessionNotice() {
  const searchParams = useSearchParams();
  if (searchParams.get("reason") !== "session_expired") return null;
  return (
    <div
      className="rounded-xl p-3.5 text-sm border"
      style={{
        backgroundColor: "var(--sev-medium-bg)",
        borderColor: "var(--sev-medium)",
      }}
    >
      Your session expired or your GitHub sign-in was revoked. Please sign in with GitHub again.
    </div>
  );
}

export default function HomePage() {
  const [user, setUser] = useState<UserInfo | null>(null);
  const [quota, setQuota] = useState<QuotaSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [loginError, setLoginError] = useState<string | null>(null);

  useEffect(() => {
    fetchMe()
      .then((res) => {
        setUser(res.user);
        setQuota(res.quota);
      })
      .catch(() => {
        setUser(null);
      })
      .finally(() => setLoading(false));
  }, []);

  const handleSignIn = async () => {
    setLoginError(null);
    try {
      const { authorize_url } = await getGitHubLoginUrl();
      window.location.href = authorize_url;
    } catch (err) {
      setLoginError(err instanceof Error ? err.message : "Unable to start GitHub OAuth");
    }
  };

  const handleLogout = async () => {
    await logoutUser();
    setUser(null);
    setQuota(null);
  };

  return (
    <>
      <Navbar user={user} quota={quota} onLogout={handleLogout} />
      <main className="flex-1 max-w-6xl mx-auto w-full px-4 py-12 space-y-12">
        <section className="sakura-surface rounded-3xl p-8 md:p-12 space-y-6 relative overflow-hidden">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-medium sakura-surface">
            <Sparkles className="w-3.5 h-3.5" style={{ color: "var(--accent)" }} />
            <span>Static Analysis + AI Verification for Students</span>
          </div>

          <h1 className="font-display text-3xl sm:text-5xl font-bold leading-tight max-w-3xl">
            Spot real bugs and leaked secrets before they reach production.
          </h1>

          <p className="text-base sm:text-lg max-w-2xl leading-relaxed" style={{ color: "var(--text-muted)" }}>
            Code Doctor combines Semgrep, Gitleaks, and OSV-Scanner with AI tutoring to explain why vulnerabilities
            happen and guide you toward safe fixes—without ever running or installing your repository code.
          </p>

          <div className="flex flex-wrap items-center gap-4 pt-2">
            {loading ? (
              <span className="text-sm" style={{ color: "var(--text-muted)" }}>
                Checking session...
              </span>
            ) : user ? (
              <>
                <Link href="/scan">
                  <SakuraButton type="button">Start Scanning Repositories</SakuraButton>
                </Link>
                <Link href="/health">
                  <SakuraButton type="button" variant="outline">
                    Open Profile Health
                  </SakuraButton>
                </Link>
              </>
            ) : (
              <SakuraButton type="button" onClick={handleSignIn}>
                <Github className="w-4 h-4" />
                Sign in with GitHub (Minimum Permissions)
              </SakuraButton>
            )}
          </div>

          {loginError && <p className="text-sm text-red-400">{loginError}</p>}

          <Suspense fallback={null}>
            <SessionNotice />
          </Suspense>

          <p className="text-xs pt-2" style={{ color: "var(--text-muted)" }}>
            Note: Automated scanners and AI tutoring help find common issues, but never guarantee that any code is
            completely safe.
          </p>
        </section>

        <section className="grid sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {[
            {
              icon: ShieldCheck,
              title: "3 Scanners + AI Triage",
              desc: "Merges Semgrep, Gitleaks, and OSV-Scanner findings, deduplicates overlaps, and verifies serious issues first.",
            },
            {
              icon: BookOpen,
              title: "Learning Mode & Proofs",
              desc: "Try fixing bugs from a hint first, paste your fix to re-check it, and inspect Proof-of-Bug examples.",
            },
            {
              icon: KeyRound,
              title: "Secret Redaction & Guide",
              desc: "Secrets are masked before storage or LLM review, paired with a step-by-step Git history cleanup guide.",
            },
            {
              icon: Lock,
              title: "Least-Privilege Security",
              desc: "Minimum GitHub OAuth scopes, non-root isolated cloning, and security findings gated to admin/push access.",
            },
          ].map(({ icon: Icon, title, desc }) => (
            <div key={title} className="sakura-surface rounded-2xl p-5 space-y-2.5">
              <Icon className="w-5 h-5" style={{ color: "var(--accent)" }} />
              <h2 className="font-display text-lg font-semibold">{title}</h2>
              <p className="text-sm leading-relaxed" style={{ color: "var(--text-muted)" }}>
                {desc}
              </p>
            </div>
          ))}
        </section>
      </main>
    </>
  );
}
