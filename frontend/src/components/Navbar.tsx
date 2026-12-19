"use client";

import React from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { Activity, History, LogOut, Moon, SearchCode, Sun } from "lucide-react";
import { useSakuraTheme } from "./ThemeProvider";
import { QuotaBadge } from "./QuotaBadge";
import type { QuotaSummary, UserInfo } from "@/lib/types";

interface NavbarProps {
  user: UserInfo | null;
  quota: QuotaSummary | null;
  onLogout?: () => void;
}

export function Navbar({ user, quota, onLogout }: NavbarProps) {
  const pathname = usePathname();
  const { theme, toggleTheme, accent } = useSakuraTheme();

  const navLinks = [
    { href: "/scan", label: "Scan Repo", icon: SearchCode },
    { href: "/history", label: "History", icon: History },
    { href: "/health", label: "Profile Health", icon: Activity },
  ];

  return (
    <header
      className="sticky top-0 z-30 backdrop-blur-md border-b"
      style={{
        backgroundColor: theme === "dark" ? "rgba(26, 18, 32, 0.85)" : "rgba(253, 246, 248, 0.88)",
        borderColor: "var(--border-subtle)",
      }}
    >
      <div className="max-w-6xl mx-auto px-4 py-3 flex flex-wrap items-center justify-between gap-3">
        <Link href="/" className="flex items-center gap-2.5 group">
          <span
            className="w-8 h-8 rounded-xl flex items-center justify-center text-sm font-bold"
            style={{ backgroundColor: "var(--accent-btn-bg)", color: "var(--accent-btn-text)" }}
          >
            桜
          </span>
          <div>
            <span className="font-display text-lg font-semibold tracking-tight block leading-none">
              Code Doctor
            </span>
            <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
              Security &amp; Bug Mentor
            </span>
          </div>
        </Link>

        {user && (
          <nav className="flex items-center gap-1.5">
            {navLinks.map(({ href, label, icon: Icon }) => {
              const active = pathname === href;
              return (
                <Link
                  key={href}
                  href={href}
                  className="px-3 py-1.5 rounded-lg text-sm font-medium inline-flex items-center gap-1.5 transition-colors"
                  style={{
                    backgroundColor: active ? "var(--bg-surface-elevated)" : "transparent",
                    color: active ? "var(--accent)" : "var(--text-primary)",
                    border: active ? "1px solid var(--border-subtle)" : "1px solid transparent",
                  }}
                >
                  <Icon className="w-4 h-4" />
                  <span className="hidden sm:inline">{label}</span>
                </Link>
              );
            })}
          </nav>
        )}

        <div className="flex items-center gap-2.5">
          {user && <QuotaBadge quota={quota} />}

          <span
            className="hidden md:inline-flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-full sakura-surface"
            title="Current dynamic accent colour (cycles on main button clicks)"
          >
            <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: accent.hex }} />
            <span style={{ color: "var(--text-muted)" }}>{accent.label}</span>
          </span>

          <button
            type="button"
            onClick={toggleTheme}
            aria-label="Toggle dark and light theme"
            className="p-2 rounded-xl sakura-surface cursor-pointer hover:opacity-90"
          >
            {theme === "dark" ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>

          {user && onLogout && (
            <div className="flex items-center gap-2">
              <div className="flex items-center gap-2 px-2.5 py-1 rounded-xl sakura-surface">
                {user.avatar_url ? (
                  // eslint-disable-next-line @next/next/no-img-element
                  <img
                    src={user.avatar_url}
                    alt={`${user.username} avatar`}
                    referrerPolicy="no-referrer"
                    className="w-6 h-6 rounded-full object-cover"
                  />
                ) : (
                  <span
                    className="w-6 h-6 rounded-full flex items-center justify-center text-[11px] font-bold"
                    style={{ backgroundColor: "var(--accent-btn-bg)", color: "var(--accent-btn-text)" }}
                  >
                    {user.username.slice(0, 1).toUpperCase()}
                  </span>
                )}
                <span className="hidden sm:inline text-xs font-medium">@{user.username}</span>
              </div>
              <button
                type="button"
                onClick={onLogout}
                className="px-3 py-1.5 rounded-xl sakura-surface text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer hover:opacity-90"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Logout</span>
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}
