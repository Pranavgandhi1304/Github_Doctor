"use client";

import React, { createContext, useCallback, useContext, useEffect, useState, useSyncExternalStore } from "react";
import {
  ACCENT_PALETTE,
  type AccentColor,
  type ThemeMode,
  getAccentById,
  pickNextAccent,
} from "@/lib/theme";

const themeListeners = new Set<() => void>();

function subscribeThemeStore(onStoreChange: () => void) {
  themeListeners.add(onStoreChange);
  window.addEventListener("storage", onStoreChange);
  return () => {
    themeListeners.delete(onStoreChange);
    window.removeEventListener("storage", onStoreChange);
  };
}

function notifyThemeStore() {
  for (const listener of themeListeners) {
    listener();
  }
}

function readThemeSnapshot(): ThemeMode {
  return localStorage.getItem("cd_theme") === "light" ? "light" : "dark";
}

function readAccentIdSnapshot(): string | null {
  return localStorage.getItem("cd_accent");
}

interface ThemeContextValue {
  theme: ThemeMode;
  toggleTheme: () => void;
  accent: AccentColor;
  cycleAccent: () => void;
  petalTintUntil: number;
}

const ThemeContext = createContext<ThemeContextValue>({
  theme: "dark",
  toggleTheme: () => {},
  accent: ACCENT_PALETTE[0],
  cycleAccent: () => {},
  petalTintUntil: 0,
});

function applyCssTokens(theme: ThemeMode, accent: AccentColor) {
  const root = document.documentElement;
  root.setAttribute("data-theme", theme);
  root.style.setProperty("--accent", accent.hex);
  root.style.setProperty("--accent-glow", accent.glow);
  if (theme === "dark") {
    root.style.setProperty("--accent-btn-bg", accent.darkSurface);
    root.style.setProperty("--accent-btn-text", accent.onAccent);
  } else {
    root.style.setProperty("--accent-btn-bg", accent.lightSurface);
    root.style.setProperty("--accent-btn-text", "#FFFFFF");
  }
}

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  const theme = useSyncExternalStore<ThemeMode>(subscribeThemeStore, readThemeSnapshot, () => "dark");
  const accentId = useSyncExternalStore(subscribeThemeStore, readAccentIdSnapshot, () => ACCENT_PALETTE[0].id);
  const accent = getAccentById(accentId);
  const [petalTintUntil, setPetalTintUntil] = useState<number>(0);

  useEffect(() => {
    applyCssTokens(theme, accent);
  }, [theme, accent]);

  const toggleTheme = useCallback(() => {
    const next: ThemeMode = theme === "dark" ? "light" : "dark";
    localStorage.setItem("cd_theme", next);
    applyCssTokens(next, accent);
    notifyThemeStore();
  }, [theme, accent]);

  const cycleAccent = useCallback(() => {
    const next = pickNextAccent(accent.id);
    localStorage.setItem("cd_accent", next.id);
    applyCssTokens(theme, next);
    setPetalTintUntil(Date.now() + 1800);
    notifyThemeStore();
  }, [theme, accent.id]);

  return (
    <ThemeContext.Provider value={{ theme, toggleTheme, accent, cycleAccent, petalTintUntil }}>
      {children}
    </ThemeContext.Provider>
  );
}

export function useSakuraTheme() {
  return useContext(ThemeContext);
}
