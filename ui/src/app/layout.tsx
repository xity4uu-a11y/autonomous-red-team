import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Aegis Red-Blue | Enterprise AI-Code Immune System",
  description:
    "Autonomous Red Team AI-Code Auditor, Self-Healing Patcher, and Zero-Trust Judge Sandbox Control Plane.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen font-sans antialiased selection:bg-sky-500/30 selection:text-sky-100">
        {children}
      </body>
    </html>
  );
}
