"use client";

import React, { useState } from "react";
import {
  AlertOctagon,
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  FileCode2,
  Flag,
  Info,
  KeyRound,
  ShieldAlert,
} from "lucide-react";
import { submitNotABug } from "@/lib/api";
import type { Finding, ProofOfBug, QuotaSummary, Severity } from "@/lib/types";
import { LearningModePanel } from "./LearningModePanel";

const SEVERITY_META: Record<
  Severity,
  { label: string; colorVar: string; bgVar: string; Icon: React.ComponentType<{ className?: string }> }
> = {
  critical: {
    label: "CRITICAL",
    colorVar: "var(--sev-critical)",
    bgVar: "var(--sev-critical-bg)",
    Icon: AlertOctagon,
  },
  high: {
    label: "HIGH",
    colorVar: "var(--sev-high)",
    bgVar: "var(--sev-high-bg)",
    Icon: ShieldAlert,
  },
  medium: {
    label: "MEDIUM",
    colorVar: "var(--sev-medium)",
    bgVar: "var(--sev-medium-bg)",
    Icon: AlertTriangle,
  },
  low: {
    label: "LOW",
    colorVar: "var(--sev-low)",
    bgVar: "var(--sev-low-bg)",
    Icon: Info,
  },
};

interface FindingCardProps {
  finding: Finding;
  scanId: string;
  learningMode: boolean;
  onFeedbackChange: (findingId: string, notABug: boolean) => void;
  onOpenProof: (proof: ProofOfBug) => void;
  onOpenLeakedGuide: () => void;
  onQuotaUpdate?: (q: QuotaSummary) => void;
}

export function FindingCard({
  finding,
  scanId,
  learningMode,
  onFeedbackChange,
  onOpenProof,
  onOpenLeakedGuide,
  onQuotaUpdate,
}: FindingCardProps) {
  const [submittingFeedback, setSubmittingFeedback] = useState(false);
  const sev = SEVERITY_META[finding.severity] || SEVERITY_META.medium;
  const SevIcon = sev.Icon;

  const toggleNotABug = async () => {
    setSubmittingFeedback(true);
    try {
      const next = !finding.not_a_bug;
      await submitNotABug(scanId, finding.id, next);
      onFeedbackChange(finding.id, next);
    } finally {
      setSubmittingFeedback(false);
    }
  };

  return (
    <article
      className={`sakura-surface rounded-2xl p-5 space-y-4 ${finding.not_a_bug ? "opacity-60" : ""}`}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            {/* Fixed severity pill with icon + text label (never colour-only) */}
            <span
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-bold border"
              style={{
                color: sev.colorVar,
                backgroundColor: sev.bgVar,
                borderColor: sev.colorVar,
              }}
            >
              <SevIcon className="w-3.5 h-3.5" />
              {sev.label}
            </span>

            {finding.scanners.map((sc) => (
              <span
                key={sc}
                className="text-[11px] font-medium px-2 py-0.5 rounded-md sakura-surface"
                style={{ color: "var(--text-muted)" }}
              >
                {sc}
              </span>
            ))}

            {finding.cwe && (
              <span className="text-[11px] font-mono-code px-2 py-0.5 rounded-md sakura-surface">
                {finding.cwe}
              </span>
            )}

            {finding.confidence !== null && finding.confidence !== undefined && (
              <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                AI confidence: {Math.round(finding.confidence * 100)}%
              </span>
            )}
          </div>

          <h3 className="font-display text-lg font-semibold">{finding.title}</h3>
          <p className="text-xs font-mono-code inline-flex items-center gap-1.5" style={{ color: "var(--text-muted)" }}>
            <FileCode2 className="w-3.5 h-3.5" />
            {finding.file_path} : lines {finding.start_line}–{finding.end_line}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {finding.proof_of_bug && (
            <button
              type="button"
              onClick={() => onOpenProof(finding.proof_of_bug!)}
              className="px-3 py-1.5 rounded-xl sakura-surface text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer"
              style={{ color: "var(--accent)" }}
            >
              <BookOpen className="w-3.5 h-3.5" />
              Proof of Bug
            </button>
          )}

          {finding.has_leaked_key_guide && (
            <button
              type="button"
              onClick={onOpenLeakedGuide}
              className="px-3 py-1.5 rounded-xl text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer border"
              style={{
                borderColor: "var(--sev-critical)",
                color: "var(--sev-critical)",
                backgroundColor: "var(--sev-critical-bg)",
              }}
            >
              <KeyRound className="w-3.5 h-3.5" />
              Leaked Key Guide
            </button>
          )}

          <button
            type="button"
            disabled={submittingFeedback}
            onClick={toggleNotABug}
            className="px-3 py-1.5 rounded-xl sakura-surface text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer"
          >
            {finding.not_a_bug ? (
              <>
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                Marked Not a Bug
              </>
            ) : (
              <>
                <Flag className="w-3.5 h-3.5" />
                Not a bug
              </>
            )}
          </button>
        </div>
      </div>

      {finding.redacted_secret_preview && (
        <div
          className="text-xs px-3 py-2 rounded-xl border"
          style={{
            borderColor: "var(--sev-critical)",
            backgroundColor: "var(--sev-critical-bg)",
          }}
        >
          Redacted secret detected: <span className="font-mono-code font-semibold">{finding.redacted_secret_preview}</span>
        </div>
      )}

      <pre
        className="font-mono-code text-xs p-3.5 rounded-xl overflow-x-auto text-[#FDF6F0]"
        style={{ backgroundColor: "var(--bg-code)" }}
      >
        {finding.snippet}
      </pre>

      <div className="grid md:grid-cols-2 gap-3 text-sm">
        <div className="space-y-1">
          <p className="text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
            Why it happens
          </p>
          <p className="leading-relaxed">{finding.explanation}</p>
        </div>
        {finding.impact && (
          <div className="space-y-1">
            <p className="text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
              Potential Impact
            </p>
            <p className="leading-relaxed">{finding.impact}</p>
          </div>
        )}
      </div>

      {learningMode ? (
        <LearningModePanel finding={finding} scanId={scanId} onQuotaUpdate={onQuotaUpdate} />
      ) : (
        finding.suggested_fix && (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <p className="text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--accent)" }}>
                Suggested Fix
              </p>
              <button
                type="button"
                onClick={() => navigator.clipboard.writeText(finding.suggested_fix || "")}
                className="text-xs px-2.5 py-1 rounded-lg sakura-surface cursor-pointer"
              >
                Copy Fix
              </button>
            </div>
            <pre
              className="font-mono-code text-xs p-3 rounded-xl overflow-x-auto whitespace-pre-wrap text-[#FDF6F0]"
              style={{ backgroundColor: "var(--bg-code)" }}
            >
              {finding.suggested_fix}
            </pre>
          </div>
        )
      )}
    </article>
  );
}
