"use client";

import React, { useEffect, useState } from "react";
import { KeyRound, X } from "lucide-react";
import { getLeakedKeyGuide } from "@/lib/api";
import type { LeakedKeyGuide as LeakedKeyGuideType } from "@/lib/types";

export function LeakedKeyGuideModal({ onClose }: { onClose: () => void }) {
  const [guide, setGuide] = useState<LeakedKeyGuideType | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getLeakedKeyGuide()
      .then(setGuide)
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load guide"));
  }, []);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
    >
      <div className="sakura-surface rounded-2xl max-w-2xl w-full p-6 max-h-[90vh] overflow-y-auto space-y-4">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <KeyRound className="w-5 h-5" style={{ color: "var(--sev-critical)" }} />
            <h3 className="font-display text-xl font-semibold">
              {guide?.title || "Leaked Secret & Key Remediation Guide"}
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close leaked key guide"
            className="p-1.5 rounded-lg sakura-surface cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {error && <p className="text-sm text-red-400">{error}</p>}

        {guide && (
          <>
            <div
              className="rounded-xl p-3 text-xs font-medium border"
              style={{
                backgroundColor: "var(--sev-critical-bg)",
                borderColor: "var(--sev-critical)",
                color: "var(--text-primary)",
              }}
            >
              {guide.warning}
            </div>

            <div className="space-y-3">
              {guide.steps.map((s) => (
                <div key={s.step} className="rounded-xl p-4 border" style={{ borderColor: "var(--border-subtle)" }}>
                  <h4 className="font-semibold text-sm">
                    Step {s.step}: {s.title}
                  </h4>
                  <p className="text-sm mt-1" style={{ color: "var(--text-muted)" }}>
                    {s.details}
                  </p>
                  {s.commands && s.commands.length > 0 && (
                    <pre
                      className="font-mono-code text-xs p-3 rounded-lg mt-2 overflow-x-auto text-[#FDF6F0]"
                      style={{ backgroundColor: "var(--bg-code)" }}
                    >
                      {s.commands.join("\n")}
                    </pre>
                  )}
                </div>
              ))}
            </div>
          </>
        )}
      </div>
    </div>
  );
}
