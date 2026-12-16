"use client";

import React, { useState } from "react";
import { Check, Copy, Eye, Lightbulb, RefreshCw } from "lucide-react";
import { recheckPastedFix } from "@/lib/api";
import type { Finding, QuotaSummary } from "@/lib/types";
import { SakuraButton } from "./SakuraButton";

interface LearningModePanelProps {
  finding: Finding;
  scanId: string;
  onQuotaUpdate?: (q: QuotaSummary) => void;
}

export function LearningModePanel({ finding, scanId, onQuotaUpdate }: LearningModePanelProps) {
  const [revealFix, setRevealFix] = useState(false);
  const [copied, setCopied] = useState(false);
  const [language, setLanguage] = useState<"python" | "javascript" | "typescript">(() => {
    const fp = finding.file_path.toLowerCase();
    if (fp.endsWith(".ts") || fp.endsWith(".tsx")) return "typescript";
    if (fp.endsWith(".js") || fp.endsWith(".jsx")) return "javascript";
    return "python";
  });
  const [pastedCode, setPastedCode] = useState("");
  const [checking, setChecking] = useState(false);
  const [recheckRes, setRecheckRes] = useState<{
    still_detected: boolean;
    scanner_available: boolean;
    matches: Array<{ scanner: string; rule_id: string; message: string; line: number }>;
    note: string;
  } | null>(null);
  const [error, setError] = useState<string | null>(null);

  const copyFix = async () => {
    if (!finding.suggested_fix) return;
    await navigator.clipboard.writeText(finding.suggested_fix);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleRecheck = async () => {
    if (!pastedCode.trim()) return;
    setChecking(true);
    setError(null);
    try {
      const res = await recheckPastedFix(scanId, finding.id, language, pastedCode);
      setRecheckRes(res);
      if (res.quota && onQuotaUpdate) {
        onQuotaUpdate(res.quota);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to re-check pasted fix");
    } finally {
      setChecking(false);
    }
  };

  return (
    <div
      className="rounded-xl p-4 space-y-3 border"
      style={{
        backgroundColor: "var(--bg-surface-elevated)",
        borderColor: "var(--border-subtle)",
      }}
    >
      <div className="flex items-start gap-2">
        <Lightbulb className="w-4 h-4 shrink-0 mt-0.5" style={{ color: "var(--accent)" }} />
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--accent)" }}>
            Learning Hint
          </p>
          <p className="text-sm mt-1">
            {finding.hint || "Think about how untrusted input enters this expression and how to separate data from code."}
          </p>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2 pt-1">
        <SakuraButton
          type="button"
          variant="outline"
          className="text-xs px-3 py-1.5"
          onClick={() => setRevealFix((v) => !v)}
        >
          <Eye className="w-3.5 h-3.5" />
          {revealFix ? "Hide Full Fix" : "Reveal Full Fix"}
        </SakuraButton>

        {revealFix && finding.suggested_fix && (
          <button
            type="button"
            onClick={copyFix}
            className="px-3 py-1.5 rounded-xl sakura-surface text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            {copied ? "Copied" : "Copy Fix"}
          </button>
        )}
      </div>

      {revealFix && finding.suggested_fix && (
        <pre
          className="font-mono-code text-xs p-3 rounded-xl overflow-x-auto whitespace-pre-wrap text-[#FDF6F0]"
          style={{ backgroundColor: "var(--bg-code)" }}
        >
          {finding.suggested_fix}
        </pre>
      )}

      <div className="pt-2 border-t space-y-2" style={{ borderColor: "var(--border-subtle)" }}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label className="text-xs font-semibold">
            Try Fixing It Yourself (Paste &amp; Re-check — does not use repo scan quota)
          </label>
          <select
            value={language}
            onChange={(e) => setLanguage(e.target.value as "python" | "javascript" | "typescript")}
            className="text-xs rounded-lg px-2 py-1 sakura-surface"
          >
            <option value="python">Python</option>
            <option value="javascript">JavaScript</option>
            <option value="typescript">TypeScript</option>
          </select>
        </div>
        <textarea
          rows={4}
          value={pastedCode}
          onChange={(e) => setPastedCode(e.target.value)}
          placeholder="Paste your updated snippet here to run a static re-check (max 20 re-checks per 5 hours)..."
          className="w-full rounded-xl p-3 text-xs font-mono-code sakura-surface focus:outline-none"
        />
        <div className="flex items-center justify-between gap-3">
          <SakuraButton
            type="button"
            className="text-xs px-3.5 py-1.5"
            disabled={checking || !pastedCode.trim()}
            onClick={handleRecheck}
          >
            <RefreshCw className={`w-3.5 h-3.5 ${checking ? "animate-spin" : ""}`} />
            {checking ? "Checking..." : "Re-check Pasted Fix"}
          </SakuraButton>
          <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
            Code is never executed or installed.
          </span>
        </div>

        {error && <p className="text-xs text-red-400">{error}</p>}

        {recheckRes && (
          <div
            className="rounded-xl p-3 text-xs border space-y-1"
            style={{
              borderColor: recheckRes.still_detected ? "var(--sev-high)" : "var(--sev-low)",
              backgroundColor: recheckRes.still_detected ? "var(--sev-high-bg)" : "var(--sev-low-bg)",
            }}
          >
            <p className="font-semibold">
              {recheckRes.still_detected
                ? `Scanner still detects ${recheckRes.matches.length} issue(s) in your pasted fix.`
                : recheckRes.scanner_available
                  ? "The static scanner no longer detects that rule in your pasted snippet."
                  : "Scanner binary is unavailable in this environment."}
            </p>
            {recheckRes.matches.map((m, idx) => (
              <p key={idx} className="font-mono-code">
                [{m.scanner}] {m.rule_id} (line {m.line}): {m.message}
              </p>
            ))}
            <p style={{ color: "var(--text-muted)" }}>{recheckRes.note}</p>
          </div>
        )}
      </div>
    </div>
  );
}
