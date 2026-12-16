"use client";

import React, { useState } from "react";
import { useSakuraTheme } from "./ThemeProvider";

interface SakuraButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "primary" | "outline";
  children: React.ReactNode;
}

interface Ripple {
  id: number;
  x: number;
  y: number;
  size: number;
}

export function SakuraButton({
  variant = "primary",
  className = "",
  onClick,
  children,
  disabled,
  ...rest
}: SakuraButtonProps) {
  const { cycleAccent } = useSakuraTheme();
  const [ripples, setRipples] = useState<Ripple[]>([]);

  const handleClick = (e: React.MouseEvent<HTMLButtonElement>) => {
    if (!disabled) {
      const rect = e.currentTarget.getBoundingClientRect();
      const size = Math.max(rect.width, rect.height);
      const x = e.clientX - rect.left - size / 2;
      const y = e.clientY - rect.top - size / 2;
      const id = Date.now() + Math.random();
      setRipples((prev) => [...prev.slice(-2), { id, x, y, size }]);
      setTimeout(() => {
        setRipples((prev) => prev.filter((r) => r.id !== id));
      }, 550);
      cycleAccent();
    }
    onClick?.(e);
  };

  const baseStyle =
    variant === "primary"
      ? "sakura-btn font-semibold px-5 py-2.5 rounded-xl cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
      : "sakura-btn-outline font-medium px-4 py-2 rounded-xl cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed";

  return (
    <button
      {...rest}
      disabled={disabled}
      onClick={handleClick}
      className={`${baseStyle} inline-flex items-center justify-center gap-2 ${className}`}
    >
      {ripples.map((r) => (
        <span
          key={r.id}
          className="sakura-ripple-span"
          style={{ left: r.x, top: r.y, width: r.size, height: r.size }}
        />
      ))}
      <span className="relative z-10 inline-flex items-center gap-2">{children}</span>
    </button>
  );
}
