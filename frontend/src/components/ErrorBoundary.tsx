"use client";

import { Component, type ReactNode } from "react";
import { AlertTriangle, RefreshCw } from "lucide-react";

interface Props {
  children: ReactNode;
  fallback?: ReactNode;
}

interface State {
  hasError: boolean;
  error: Error | null;
}

export class ErrorBoundary extends Component<Props, State> {
  constructor(props: Props) {
    super(props);
    this.state = { hasError: false, error: null };
  }

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, error };
  }

  render() {
    if (this.state.hasError) {
      if (this.props.fallback) return this.props.fallback;
      return (
        <div className="min-h-screen bg-[#060911] flex items-center justify-center p-6">
          <div className="max-w-md w-full rounded-xl border border-red-900/50 bg-[#0B1120] p-8 space-y-4 text-center">
            <div className="flex justify-center">
              <div className="w-12 h-12 rounded-full bg-red-500/15 border border-red-500/30 flex items-center justify-center">
                <AlertTriangle className="w-6 h-6 text-red-400" />
              </div>
            </div>
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Platform Error</h2>
              <p className="text-xs text-slate-400 mt-1">
                {this.state.error?.message || "An unexpected error occurred."}
              </p>
            </div>
            <button
              onClick={() => {
                this.setState({ hasError: false, error: null });
                window.location.reload();
              }}
              className="inline-flex items-center gap-2 rounded-lg bg-cyan-500/15 border border-cyan-400/40 px-4 py-2 text-xs font-medium text-cyan-300 hover:bg-cyan-500/25"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Reload Platform
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

export function PanelErrorFallback({ onRetry }: { onRetry?: () => void }) {
  return (
    <div className="rounded-xl border border-red-900/40 bg-[#0B1120] p-6 text-center space-y-3">
      <AlertTriangle className="w-5 h-5 text-red-400 mx-auto" />
      <p className="text-xs text-slate-400">Failed to render this panel.</p>
      {onRetry && (
        <button
          onClick={onRetry}
          className="text-xs text-cyan-400 hover:text-cyan-300 font-mono"
        >
          retry
        </button>
      )}
    </div>
  );
}
