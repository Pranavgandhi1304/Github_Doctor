"use client";

import React, { Suspense, useEffect, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { Loader2 } from "lucide-react";
import { completeGitHubCallback } from "@/lib/api";

function CallbackInner() {
  const params = useSearchParams();
  const router = useRouter();
  const code = params.get("code");
  const state = params.get("state");
  const oauthError = params.get("error");
  const oauthErrorDesc = params.get("error_description");
  const [callbackError, setCallbackError] = useState<string | null>(null);

  let derivedError: string | null = callbackError;
  if (!derivedError && oauthError) {
    if (oauthError === "access_denied") {
      derivedError = "GitHub sign-in was cancelled or denied. You can return home and try again whenever you are ready.";
    } else {
      derivedError = oauthErrorDesc || "GitHub sign-in could not be completed. Please try again.";
    }
  } else if (!derivedError && (!code || !state)) {
    derivedError = "Missing GitHub OAuth code or state parameter. Please start sign-in from the home page.";
  }

  useEffect(() => {
    if (oauthError || !code || !state) {
      return;
    }
    completeGitHubCallback(code, state)
      .then(() => {
        router.replace("/scan");
      })
      .catch((err) => {
        setCallbackError(err instanceof Error ? err.message : "GitHub sign-in failed");
      });
  }, [code, state, oauthError, router]);

  const error = derivedError;

  return (
    <div className="min-h-screen flex items-center justify-center p-4">
      <div className="sakura-surface rounded-2xl p-8 max-w-md w-full text-center space-y-3">
        {error ? (
          <>
            <h1 className="font-display text-xl font-semibold">Sign-In Failed</h1>
            <p className="text-sm text-red-400">{error}</p>
            <button
              type="button"
              onClick={() => router.replace("/")}
              className="sakura-btn px-4 py-2 rounded-xl text-sm font-semibold cursor-pointer"
            >
              Return Home
            </button>
          </>
        ) : (
          <>
            <Loader2 className="w-7 h-7 animate-spin mx-auto" style={{ color: "var(--accent)" }} />
            <h1 className="font-display text-xl font-semibold">Completing GitHub Sign-In</h1>
            <p className="text-sm" style={{ color: "var(--text-muted)" }}>
              Verifying session state and loading your scan quota...
            </p>
          </>
        )}
      </div>
    </div>
  );
}

export default function AuthCallbackPage() {
  return (
    <Suspense fallback={<div className="min-h-screen flex items-center justify-center">Loading...</div>}>
      <CallbackInner />
    </Suspense>
  );
}
