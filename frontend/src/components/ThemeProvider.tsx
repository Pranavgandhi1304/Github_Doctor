"use client";

import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import {
  ACCENT_PALETTE,
  type AccentColor,
  type ThemeMode,
  getAccentById,
  pickNextAccent,
} from "@/lib/theme";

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
  const [theme, setTheme] = useState<ThemeMode>("dark");
  const [accent, setAccent] = useState<AccentColor>(ACCENT_PALETTE[0]);
  const [petalTintUntil, setPetalTintUntil] = useState<number>(0);

  useEffect(() => {
    const savedTheme = (localStorage.getItem("cd_theme") as ThemeMode | null) || "dark";
    const savedAccentId = localStorage.getItem("cd_accent");
    const resolvedTheme: ThemeMode = savedTheme === "light" ? "light" : "dark";
    const resolvedAccent = getAccentById(savedAccentId);
    setTheme(resolvedTheme);
    setAccent(resolvedAccent);
    applyCssTokens(resolvedTheme, resolvedAccent);
  }, []);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => {
      const next: ThemeMode = prev === "dark" ? "light" : "dark";
      localStorage.setItem("cd_theme", next);
      applyCssTokens(next, accent);
      return next;
    });
  }, [accent]);

  const cycleAccent = useCallback(() => {
    setAccent((prev) => {
      const next = pickNextAccent(prev.id);
      localStorage.setItem("cd_accent", next.id);
      applyCssTokens(theme, next);
      setPetalTintUntil(Date.now() + 1800);
      return next;
    });
  }, [theme]);

  return (
    <ThemeContext.Provider value={{ theme, toggleTheme, accent, cycleAccent, petalTintUntil }}>
      {children}
    </ThemeContext.Provider>
  );
}

export function useSakuraTheme() {
  return useContext(ThemeContext);
}
