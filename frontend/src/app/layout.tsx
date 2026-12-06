import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "MIRAGE | Adaptive Cyber Deception & Threat Intelligence",
  description: "Signal in the Noise — Don't just detect the threat. Make the threat reveal itself.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#060911] text-slate-200 antialiased">
        {children}
      </body>
    </html>
  );
}
