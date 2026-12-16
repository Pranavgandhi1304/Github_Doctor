"use client";

import React from "react";
import { AlertCircle, CheckCircle2, Loader2 } from "lucide-react";
import type { ScanStatus } from "@/lib/types";

const STAGES: Array<{ key: ScanStatus; label: string }> = [
  { key: "queued", label: "Queued" },
  { key: "cloning", label: "Cloning" },
  { key: "scanning", label: "Scanning" },
  { key: "analysing", label: "Analysing" },
  { key: "done", label: "Done" },
];

export function ScanProgress({
  status,
  errorMessage,
}: {
  status: ScanStatus;
  errorMessage?: string | null;
}) {
  const currentIdx = STAGES.findIndex((s) => s.key === status);

  if (status === "failed") {
    return (
      <div
        className="rounded-2xl p-4 border flex items-start gap-3"
        style={{
          backgroundColor: "var(--sev-critical-bg)",
          borderColor: "var(--sev-critical)",
        }}
      >
        <AlertCircle className="w-5 h-5 shrink-0 mt-0.5" style={{ color: "var(--sev-critical)" }} />
        <div>
          <p className="font-semibold text-sm" style={{ color: "var(--sev-critical)" }}>
            Scan Failed (Your scan quota slot was automatically refunded)
          </p>
          {errorMessage && (
            <p className="text-sm mt-1" style={{ color: "var(--text-primary)" }}>
              {errorMessage}
            </p>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="sakura-surface rounded-2xl p-4">
      <div className="grid grid-cols-5 gap-2">
        {STAGES.map((stage, idx) => {
          const isDone = status === "done" || idx < currentIdx;
          const isActive = status !== "done" && idx === currentIdx;
          return (
            <div key={stage.key} className="flex flex-col items-center text-center gap-1.5">
              <div
                className="w-8 h-8 rounded-full flex items-center justify-center border text-xs font-bold"
                style={{
                  backgroundColor: isDone || isActive ? "var(--accent-btn-bg)" : "var(--bg-surface-elevated)",
                  color: isDone || isActive ? "var(--accent-btn-text)" : "var(--text-muted)",
                  borderColor: isDone || isActive ? "var(--accent)" : "var(--border-subtle)",
                }}
              >
                {isDone ? (
                  <CheckCircle2 className="w-4 h-4" />
                ) : isActive ? (
                  <Loader2 className="w-4 h-4 animate-spin" />
                ) : (
                  idx + 1
                )}
              </div>
              <span
                className="text-xs font-medium"
                style={{ color: isDone || isActive ? "var(--text-primary)" : "var(--text-muted)" }}
              >
                {stage.label}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
