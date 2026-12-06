"use client";

import dynamic from "next/dynamic";
import { Suspense } from "react";
import { Crosshair } from "lucide-react";
import { ErrorBoundary } from "@/components/ErrorBoundary";

// Force client-only rendering — avoids SSR fetches hitting a cold backend
const MirageDashboard = dynamic(
  () => import("@/components/MirageDashboard").then((m) => ({ default: m.MirageDashboard })),
  { ssr: false }
);

function LoadingShell() {
  return (
    <div className="min-h-screen bg-[#060911] text-slate-200 flex flex-col">
      {/* Header skeleton */}
      <header className="border-b border-slate-800/90 bg-[#0B1120]/95">
        <div className="h-[2px] w-full bg-gradient-to-r from-transparent via-cyan-500/40 to-transparent" />
        <div className="max-w-[1100px] mx-auto px-5 py-3 flex items-center gap-3.5">
          <div className="w-9 h-9 rounded-lg bg-cyan-500/10 border border-cyan-400/20 flex items-center justify-center">
            <Crosshair className="w-5 h-5 text-cyan-400/50" />
          </div>
          <div className="space-y-1.5">
            <div className="h-4 w-20 rounded bg-slate-800 animate-pulse" />
            <div className="h-3 w-48 rounded bg-slate-800/60 animate-pulse" />
          </div>
        </div>
      </header>
      {/* Body skeleton */}
      <main className="flex-1 max-w-[1100px] w-full mx-auto px-5 py-5 space-y-5">
        <div className="rounded-xl border border-slate-800 bg-[#0B1120] h-24 animate-pulse" />
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
          {Array.from({ length: 5 }).map((_, i) => (
            <div key={i} className="rounded-xl border border-slate-800 bg-[#0B1120] h-20 animate-pulse" />
          ))}
        </div>
        <div className="grid lg:grid-cols-12 gap-5">
          <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-[#0B1120] h-96 animate-pulse" />
          <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-[#0B1120] h-96 animate-pulse" />
        </div>
      </main>
    </div>
  );
}

export default function HomePage() {
  return (
    <ErrorBoundary>
      <Suspense fallback={<LoadingShell />}>
        <MirageDashboard />
      </Suspense>
    </ErrorBoundary>
  );
}
