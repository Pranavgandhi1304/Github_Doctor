"use client";

import React from "react";
import { ShieldAlert, X } from "lucide-react";
import type { ProofOfBug } from "@/lib/types";

export function ProofOfBugModal({
  proof,
  onClose,
}: {
  proof: ProofOfBug;
  onClose: () => void;
}) {
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
    >
      <div className="sakura-surface rounded-2xl max-w-2xl w-full p-6 max-h-[90vh] overflow-y-auto space-y-4">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="w-5 h-5" style={{ color: "var(--accent)" }} />
            <h3 className="font-display text-xl font-semibold">{proof.title}</h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close proof of bug"
            className="p-1.5 rounded-lg sakura-surface cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="space-y-2">
          <p className="text-xs uppercase tracking-wider font-semibold" style={{ color: "var(--sev-critical)" }}>
            Vulnerable Pattern
          </p>
          <pre
            className="font-mono-code text-xs p-3 rounded-xl overflow-x-auto text-[#FDF6F0]"
            style={{ backgroundColor: "var(--bg-code)" }}
          >
            {proof.vulnerable_code}
          </pre>
        </div>

        <div className="space-y-2">
          <p className="text-xs uppercase tracking-wider font-semibold" style={{ color: "var(--sev-high)" }}>
            Example Attack / Trigger Input
          </p>
          <pre
            className="font-mono-code text-xs p-3 rounded-xl overflow-x-auto text-[#FDF6F0]"
            style={{ backgroundColor: "var(--bg-code)" }}
          >
            {proof.attack_input}
          </pre>
          <p className="text-sm leading-relaxed" style={{ color: "var(--text-muted)" }}>
            {proof.why_it_fails}
          </p>
        </div>

        <div className="space-y-2">
          <p className="text-xs uppercase tracking-wider font-semibold" style={{ color: "var(--sev-low)" }}>
            Safe Pattern
          </p>
          <pre
            className="font-mono-code text-xs p-3 rounded-xl overflow-x-auto text-[#FDF6F0]"
            style={{ backgroundColor: "var(--bg-code)" }}
          >
            {proof.fixed_code}
          </pre>
          <p className="text-sm leading-relaxed" style={{ color: "var(--text-muted)" }}>
            {proof.how_fix_helps}
          </p>
        </div>
      </div>
    </div>
  );
}
