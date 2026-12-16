"use client";

import React, { useEffect, useRef } from "react";
import { usePathname } from "next/navigation";
import { useSakuraTheme } from "./ThemeProvider";

interface Petal {
  x: number;
  y: number;
  size: number;
  speedY: number;
  driftX: number;
  swayAmp: number;
  swayFreq: number;
  angle: number;
  spin: number;
  alpha: number;
  blurred: boolean;
  phase: number;
}

export function SakuraCanvas() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const pathname = usePathname();
  const { accent, theme, petalTintUntil } = useSakuraTheme();
  const accentRef = useRef(accent.hex);
  const themeRef = useRef(theme);
  const tintUntilRef = useRef(petalTintUntil);

  useEffect(() => {
    accentRef.current = accent.hex;
    themeRef.current = theme;
    tintUntilRef.current = petalTintUntil;
  }, [accent.hex, theme, petalTintUntil]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const motionQuery = window.matchMedia("(prefers-reduced-motion: reduce)");
    if (motionQuery.matches) {
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      return;
    }

    const isReportPage = pathname?.startsWith("/scans/");
    let width = window.innerWidth;
    let height = window.innerHeight;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);

    const resize = () => {
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    resize();

    const isMobile = width < 768;
    const targetCount = isReportPage ? (isMobile ? 8 : 16) : isMobile ? 15 : 40;

    const makePetal = (randomY: boolean): Petal => ({
      x: Math.random() * width,
      y: randomY ? Math.random() * height : -24,
      size: 6 + Math.random() * 8,
      speedY: 0.45 + Math.random() * 0.85,
      driftX: -0.25 + Math.random() * 0.5,
      swayAmp: 0.35 + Math.random() * 0.75,
      swayFreq: 0.008 + Math.random() * 0.012,
      angle: Math.random() * Math.PI * 2,
      spin: (Math.random() - 0.5) * 0.022,
      alpha: 0.28 + Math.random() * 0.42,
      blurred: Math.random() < 0.25,
      phase: Math.random() * 1000,
    });

    const petals: Petal[] = Array.from({ length: targetCount }, () => makePetal(true));
    let rafId = 0;
    let paused = document.hidden;
    let tick = 0;

    const drawPetal = (p: Petal, tintActive: boolean) => {
      ctx.save();
      ctx.translate(p.x, p.y);
      ctx.rotate(p.angle);
      ctx.globalAlpha = p.blurred ? p.alpha * 0.58 : p.alpha;

      const baseColor = tintActive
        ? accentRef.current
        : themeRef.current === "dark"
          ? "#F8C8DC"
          : "#E88BA8";

      if (p.blurred) {
        const grad = ctx.createRadialGradient(0, 0, 1, 0, 0, p.size * 1.15);
        grad.addColorStop(0, baseColor);
        grad.addColorStop(1, "rgba(248, 200, 220, 0)");
        ctx.fillStyle = grad;
        ctx.beginPath();
        ctx.ellipse(0, 0, p.size * 1.1, p.size * 0.65, 0, 0, Math.PI * 2);
        ctx.fill();
      } else {
        ctx.fillStyle = baseColor;
        ctx.beginPath();
        ctx.moveTo(0, -p.size * 0.55);
        ctx.bezierCurveTo(p.size * 0.75, -p.size * 0.4, p.size * 0.6, p.size * 0.65, 0, p.size * 0.75);
        ctx.bezierCurveTo(-p.size * 0.6, p.size * 0.65, -p.size * 0.75, -p.size * 0.4, 0, -p.size * 0.55);
        ctx.fill();
      }
      ctx.restore();
    };

    const frame = () => {
      if (paused) return;
      tick += 1;
      ctx.clearRect(0, 0, width, height);
      const tintActive = Date.now() < tintUntilRef.current;

      for (let i = 0; i < petals.length; i++) {
        const p = petals[i];
        p.y += p.speedY;
        p.x += p.driftX + Math.sin((tick + p.phase) * p.swayFreq) * p.swayAmp;
        p.angle += p.spin;

        if (p.y > height + 24 || p.x < -30 || p.x > width + 30) {
          petals[i] = makePetal(false);
        }
        drawPetal(p, tintActive);
      }
      rafId = window.requestAnimationFrame(frame);
    };

    const onVisibility = () => {
      paused = document.hidden;
      if (!paused) {
        rafId = window.requestAnimationFrame(frame);
      } else {
        window.cancelAnimationFrame(rafId);
      }
    };

    window.addEventListener("resize", resize);
    document.addEventListener("visibilitychange", onVisibility);
    if (!paused) {
      rafId = window.requestAnimationFrame(frame);
    }

    return () => {
      window.cancelAnimationFrame(rafId);
      window.removeEventListener("resize", resize);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [pathname]);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className="fixed inset-0 pointer-events-none z-0"
    />
  );
}
