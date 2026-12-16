import type { Metadata } from "next";
import { JetBrains_Mono, Plus_Jakarta_Sans, Shippori_Mincho } from "next/font/google";
import "./globals.css";
import { SakuraCanvas } from "@/components/SakuraCanvas";
import { ThemeProvider } from "@/components/ThemeProvider";

const displayFont = Shippori_Mincho({
  subsets: ["latin"],
  weight: ["500", "600", "700"],
  variable: "--font-display",
});

const bodyFont = Plus_Jakarta_Sans({
  subsets: ["latin"],
  weight: ["400", "500", "600", "700"],
  variable: "--font-body",
});

const monoFont = JetBrains_Mono({
  subsets: ["latin"],
  weight: ["400", "500"],
  variable: "--font-mono",
});

export const metadata: Metadata = {
  title: "Code Doctor — GitHub Security & Bug Mentor",
  description:
    "Scan GitHub repositories for bugs, security issues, and leaked secrets, and learn how to fix them safely.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html
      lang="en"
      data-theme="dark"
      className={`${displayFont.variable} ${bodyFont.variable} ${monoFont.variable}`}
    >
      <body className="antialiased sakura-vignette relative selection:bg-pink-500/30">
        <ThemeProvider>
          <SakuraCanvas />
          <div className="relative z-10 min-h-screen flex flex-col">{children}</div>
        </ThemeProvider>
      </body>
    </html>
  );
}
