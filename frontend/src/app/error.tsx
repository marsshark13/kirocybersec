"use client";

import { useEffect } from "react";
import { AlertTriangle, RefreshCw } from "lucide-react";

export default function RouteError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    console.error("MIRAGE route error:", error);
  }, [error]);

  return (
    <div className="min-h-screen bg-[#060911] text-slate-200 antialiased flex items-center justify-center p-6">
      <div className="max-w-md w-full rounded-xl border border-red-900/40 bg-[#0B1120] p-8 space-y-5 text-center">
        <div className="flex justify-center">
          <div className="w-12 h-12 rounded-full bg-red-500/10 border border-red-500/30 flex items-center justify-center">
            <AlertTriangle className="w-6 h-6 text-red-400" />
          </div>
        </div>
        <div className="space-y-1.5">
          <h2 className="text-sm font-semibold text-slate-100">Platform Error</h2>
          <p className="text-xs text-slate-400 leading-relaxed">
            {error?.message || "An unexpected error occurred."}
          </p>
          {error?.digest && (
            <p className="text-[11px] font-mono text-slate-600">ref: {error.digest}</p>
          )}
        </div>
        <button
          onClick={reset}
          className="inline-flex items-center gap-2 rounded-lg bg-cyan-500/15 border border-cyan-400/35 px-4 py-2 text-xs font-medium text-cyan-300 hover:bg-cyan-500/25 transition"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Retry
        </button>
      </div>
    </div>
  );
}
