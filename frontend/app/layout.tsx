import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "NetSentry — Network Traffic Analysis & Anomaly Detection",
  description: "Explainable network behaviour intelligence powered by C++17 DPI engine",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="bg-[#0b1120] text-slate-100 antialiased min-h-screen">
        {children}
      </body>
    </html>
  );
}
