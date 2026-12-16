"use client";

import React from "react";
import { Clock, ShieldCheck } from "lucide-react";
import type { QuotaSummary } from "@/lib/types";

export function QuotaBadge({ quota }: { quota: QuotaSummary | null }) {
  if (!quota) return null;
  const { remaining, limit, next_slot_at } = quota.scans;
  const nextTime = next_slot_at
    ? new Date(next_slot_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
    : null;

  return (
    <div
      className="sakura-surface rounded-xl px-3.5 py-2 text-xs flex items-center gap-3"
      title="Rolling 5-hour repository scan quota (failed scans and cached reports do not count)"
    >
      <span className="inline-flex items-center gap-1.5 font-semibold" style={{ color: "var(--accent)" }}>
        <ShieldCheck className="w-4 h-4" />
        {remaining} of {limit} scans left
      </span>
      {nextTime && remaining < limit && (
        <span className="inline-flex items-center gap-1" style={{ color: "var(--text-muted)" }}>
          <Clock className="w-3.5 h-3.5" />
          Next slot: {nextTime}
        </span>
      )}
    </div>
  );
}
