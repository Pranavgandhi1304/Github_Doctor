export type ThemeMode = "dark" | "light";

export interface AccentColor {
  id: string;
  label: string;
  /** Primary accent hex (used for borders, highlights, petals, glow) */
  hex: string;
  /** High-contrast dark-text-friendly button surface on dark mode */
  darkSurface: string;
  /** Text colour on top of darkSurface / lightSurface (WCAG AA checked) */
  onAccent: string;
  /** Light-theme button surface (darkened slightly so white text meets WCAG AA >= 4.5:1) */
  lightSurface: string;
  /** Soft glow RGBA */
  glow: string;
}

export const ACCENT_PALETTE: AccentColor[] = [
  {
    id: "sakura",
    label: "Sakura Pink",
    hex: "#E8648B",
    darkSurface: "#E8648B",
    onAccent: "#1A1220",
    lightSurface: "#B8325B",
    glow: "rgba(232, 100, 139, 0.36)",
  },
  {
    id: "lavender",
    label: "Lavender",
    hex: "#B892E6",
    darkSurface: "#B892E6",
    onAccent: "#1A1220",
    lightSurface: "#6A42A6",
    glow: "rgba(184, 146, 230, 0.36)",
  },
  {
    id: "peach",
    label: "Peach",
    hex: "#E89B7C",
    darkSurface: "#E89B7C",
    onAccent: "#1A1220",
    lightSurface: "#A64B28",
    glow: "rgba(232, 155, 124, 0.36)",
  },
  {
    id: "mint",
    label: "Mint",
    hex: "#6EC4A7",
    darkSurface: "#6EC4A7",
    onAccent: "#12211C",
    lightSurface: "#1E7458",
    glow: "rgba(110, 196, 167, 0.36)",
  },
  {
    id: "sky",
    label: "Sky Blue",
    hex: "#79B8E6",
    darkSurface: "#79B8E6",
    onAccent: "#101E2B",
    lightSurface: "#226596",
    glow: "rgba(121, 184, 230, 0.36)",
  },
  {
    id: "gold",
    label: "Soft Gold",
    hex: "#E3BA68",
    darkSurface: "#E3BA68",
    onAccent: "#1E1608",
    lightSurface: "#8C6310",
    glow: "rgba(227, 186, 104, 0.36)",
  },
];

/**
 * Pick a different accent colour each time, never repeating the current ID back to back.
 */
export function pickNextAccent(currentId: string, randomFn: () => number = Math.random): AccentColor {
  const candidates = ACCENT_PALETTE.filter((c) => c.id !== currentId);
  const idx = Math.floor(randomFn() * candidates.length) % candidates.length;
  return candidates[idx] ?? ACCENT_PALETTE[0];
}

export function getAccentById(id: string | null | undefined): AccentColor {
  return ACCENT_PALETTE.find((c) => c.id === id) ?? ACCENT_PALETTE[0];
}

/**
 * Compute relative luminance and WCAG contrast ratio for automated contrast testing.
 */
export function hexToRgb(hex: string): [number, number, number] {
  const clean = hex.replace("#", "");
  const num = parseInt(clean, 16);
  return [(num >> 16) & 255, (num >> 8) & 255, num & 255];
}

export function relativeLuminance(hex: string): number {
  const [r, g, b] = hexToRgb(hex).map((v) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

export function contrastRatio(hexA: string, hexB: string): number {
  const l1 = relativeLuminance(hexA);
  const l2 = relativeLuminance(hexB);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}
