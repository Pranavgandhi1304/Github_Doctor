import test from "node:test";
import assert from "node:assert/strict";

const ACCENT_PALETTE = [
  { id: "sakura", hex: "#E8648B", darkSurface: "#E8648B", onAccent: "#1A1220", lightSurface: "#B8325B" },
  { id: "lavender", hex: "#B892E6", darkSurface: "#B892E6", onAccent: "#1A1220", lightSurface: "#6A42A6" },
  { id: "peach", hex: "#E89B7C", darkSurface: "#E89B7C", onAccent: "#1A1220", lightSurface: "#A64B28" },
  { id: "mint", hex: "#6EC4A7", darkSurface: "#6EC4A7", onAccent: "#12211C", lightSurface: "#1E7458" },
  { id: "sky", hex: "#79B8E6", darkSurface: "#79B8E6", onAccent: "#101E2B", lightSurface: "#226596" },
  { id: "gold", hex: "#E3BA68", darkSurface: "#E3BA68", onAccent: "#1E1608", lightSurface: "#8C6310" },
];

function pickNextAccent(currentId) {
  const candidates = ACCENT_PALETTE.filter((c) => c.id !== currentId);
  return candidates[Math.floor(Math.random() * candidates.length)];
}

function hexToRgb(hex) {
  const num = parseInt(hex.replace("#", ""), 16);
  return [(num >> 16) & 255, (num >> 8) & 255, num & 255];
}

function luminance(hex) {
  const [r, g, b] = hexToRgb(hex).map((v) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrastRatio(a, b) {
  const l1 = luminance(a);
  const l2 = luminance(b);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

test("dynamic accent cycling never repeats the same colour back-to-back", () => {
  let current = ACCENT_PALETTE[0].id;
  for (let i = 0; i < 50; i++) {
    const next = pickNextAccent(current);
    assert.notEqual(next.id, current);
    current = next.id;
  }
});

test("WCAG AA contrast (>= 4.5:1) holds for dark and light themes and all 6 accents", () => {
  // Base text vs backgrounds
  assert.ok(contrastRatio("#FDF6F0", "#1A1220") >= 4.5);
  assert.ok(contrastRatio("#FDF6F0", "#261A2E") >= 4.5);
  assert.ok(contrastRatio("#D8C5D4", "#261A2E") >= 4.5);
  assert.ok(contrastRatio("#241428", "#FDF6F8") >= 4.5);
  assert.ok(contrastRatio("#5C435F", "#FFFFFF") >= 4.5);

  for (const accent of ACCENT_PALETTE) {
    assert.ok(
      contrastRatio(accent.darkSurface, accent.onAccent) >= 4.5,
      `Dark contrast failed for ${accent.id}`
    );
    assert.ok(
      contrastRatio(accent.lightSurface, "#FFFFFF") >= 4.5,
      `Light contrast failed for ${accent.id}`
    );
  }
});
