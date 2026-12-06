"use client";

import { useMemo, useState } from "react";
import {
  Background,
  Controls,
  Edge,
  MarkerType,
  Node,
  ReactFlow,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { GitBranch } from "lucide-react";

import type {
  BehaviouralGraph as BehaviouralGraphData,
  GraphEdge,
} from "@/lib/types";

import { ChevronDown } from "lucide-react";

function Disclosure({
  title,
  children,
}: {
  title: string;
  children: React.ReactNode;
}) {
  const [open, setOpen] = useState(false);
  return (
    <div className="pt-1">
      <button
        onClick={() => setOpen(!open)}
        className="inline-flex items-center gap-1.5 text-xs text-slate-500 hover:text-slate-300 transition"
      >
        <ChevronDown
          className={`w-3.5 h-3.5 transition-transform ${open ? "rotate-180" : ""}`}
        />
        {open ? "Hide" : title}
      </button>
      {open && <div className="mt-2 animate-fade-in-up">{children}</div>}
    </div>
  );
}

// Plain-English labels for each node kind and each relationship type.
const NODE_KINDS: Record<
  string,
  { bg: string; border: string; badge: string; glow: string; icon: string }
> = {
  actor: {
    bg: "rgba(23, 17, 48, 0.88)",
    border: "#a855f7",
    badge: "ATTACKER",
    glow: "rgba(168, 85, 247, 0.28)",
    icon: "👤",
  },
  asset: {
    bg: "rgba(9, 24, 41, 0.88)",
    border: "#22d3ee",
    badge: "FAKE TARGET",
    glow: "rgba(34, 211, 238, 0.28)",
    icon: "🎣",
  },
  canary: {
    bg: "rgba(39, 19, 22, 0.88)",
    border: "#f43f5e",
    badge: "BAIT PASSWORD",
    glow: "rgba(244, 63, 94, 0.28)",
    icon: "🔑",
  },
  objective: {
    bg: "rgba(30, 22, 51, 0.88)",
    border: "#8b5cf6",
    badge: "THEIR GOAL",
    glow: "rgba(129, 140, 248, 0.30)",
    icon: "🎯",
  },
  event: {
    bg: "rgba(15, 23, 42, 0.88)",
    border: "#38bdf8",
    badge: "ACTION",
    glow: "rgba(56, 189, 248, 0.25)",
    icon: "⚡",
  },
  session: {
    bg: "rgba(15, 23, 42, 0.88)",
    border: "#64748b",
    badge: "VISIT",
    glow: "rgba(100, 116, 139, 0.25)",
    icon: "👣",
  },
};

// Clean up technical node labels for laymen.
function plainNodeLabel(nodeType: string, rawLabel: string): string {
  let label = rawLabel;
  if (nodeType === "actor") {
    // "Actor 203.0.113.88" -> "Attacker\n203.0.113.88"
    return label.replace(/^Actor\s+/i, "Attacker ");
  }
  if (nodeType === "asset") {
    // "Corp Billing REST API (Decoy)" -> "Corp Billing REST API"
    label = label.replace(/\s*\(Decoy\)\s*$/i, "");
    label = label.replace(/\s*\(OpenCanary Node\)\s*$/i, "");
    return label;
  }
  if (nodeType === "canary") {
    return label;
  }
  if (nodeType === "objective") {
    // "Privilege Escalation And Admin Takeover" -> sentence with "and"
    return label.replace(/\s+And\s+/g, " & ");
  }
  return label;
}

const EDGE_MEANINGS: Record<string, string> = {
  interacted_with: "attacked",
  pivoted_to: "moved to",
  suggests_objective: "probably trying to",
  triggered_canary: "stole the bait",
  hosts_canary: "hid the bait here",
  probed: "probed",
  logged_in: "logged into",
  exfiltrated: "stole data from",
  escalated_on: "escalated on",
};

function plainEdgeLabel(relationship: string): string {
  return (
    EDGE_MEANINGS[relationship] ?? relationship.replace(/_/g, " ")
  );
}

// Left-to-right story order: who → where → what they stole → why.
const COLUMN_ORDER = ["actor", "asset", "canary", "objective", "session", "event"];

const COLUMN_X: Record<string, number> = { actor: 0, asset: 320, canary: 640, objective: 960, session: 320, event: 640 };

export function BehaviouralGraph({ graph }: { graph: BehaviouralGraphData }) {
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null);

  const { nodes, edges, hiddenCount } = useMemo(() => {
    const grouped: Record<string, typeof graph.nodes> = {};
    for (const n of graph.nodes) {
      if (!grouped[n.node_type]) grouped[n.node_type] = [];
      grouped[n.node_type].push(n);
    }

    const rfNodes: Node[] = [];
    const rowTracker: Record<string, number> = {};

    for (const nType of COLUMN_ORDER) {
      const items = grouped[nType] || [];
      items.forEach((item) => {
        const style = NODE_KINDS[item.node_type] ?? NODE_KINDS.asset;
        const row = rowTracker[item.node_type] ?? 0;
        rowTracker[item.node_type] = row + 1;
        const x =
          COLUMN_X[item.node_type] ??
          40 + 320 * COLUMN_ORDER.indexOf(item.node_type);
        rfNodes.push({
          id: item.id,
          position: { x, y: row * 150 + 20 },
          data: {
            node_type: item.node_type,
            label: (
              <div className="text-left leading-tight">
                <div
                  className="text-[10px] font-medium uppercase tracking-wider opacity-90 mb-1"
                  style={{ color: style.border }}
                >
                  {style.icon} {style.badge}
                </div>
                <div className="text-sm font-semibold text-slate-100">
                  {plainNodeLabel(item.node_type, item.label)}
                </div>
              </div>
            ),
          },
          style: {
            background: style.bg,
            border: `1.5px solid ${style.border}`,
            borderRadius: "12px",
            padding: "12px 16px",
            backdropFilter: "blur(8px)",
            width: 250,
            boxShadow: `0 0 20px ${style.glow}`,
          },
        });
      });
    }

    // Merge duplicate edges between the same pair (same relationship + provenance)
    const merged = new Map<string, GraphEdge>();
    for (const e of graph.edges) {
      const key = `${e.source}|${e.target}|${e.relationship_type}|${e.provenance}`;
      const existing = merged.get(key);
      if (existing) {
        existing.evidence_event_ids.push(...e.evidence_event_ids);
        existing.confidence = Math.max(existing.confidence, e.confidence);
      } else {
        merged.set(key, { ...e, evidence_event_ids: [...e.evidence_event_ids] });
      }
    }
    const deduped = [...merged.values()];
    const hiddenCount = graph.edges.length - deduped.length;

    const rfEdges: Edge[] = deduped.map((e) => {
      const isObserved = e.provenance === "observed";
      const colour = isObserved ? "#22d3ee" : "#a855f7";
      const confidence = Math.round(e.confidence * 100);
      return {
        id: e.id,
        source: e.source,
        target: e.target,
        label:
          confidence >= 99
            ? plainEdgeLabel(e.relationship_type)
            : `${plainEdgeLabel(e.relationship_type)} (${confidence}%)`,
        animated: !isObserved,
        style: {
          stroke: colour,
          strokeWidth: isObserved ? 2.4 : 1.8,
          strokeDasharray: isObserved ? undefined : "7 5",
        },
        labelStyle: {
          fill: isObserved ? "#a5f3fc" : "#d8b4fe",
          fontSize: 12,
          fontFamily: "Inter, system-ui, sans-serif",
          fontWeight: 500,
        },
        labelBgStyle: {
          fill: "#060911",
          fillOpacity: 0.95,
        },
        labelBgPadding: [6, 3],
        labelBgBorderRadius: 6,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: colour,
        },
      };
    });

    return { nodes: rfNodes, edges: rfEdges, hiddenCount };
  }, [graph]);

  if (nodes.length === 0) {
    return (
      <div className="h-[440px] w-full rounded-xl border border-slate-800 bg-[#030712]/70 flex flex-col items-center justify-center gap-4 text-center p-8">
        <div className="w-14 h-14 rounded-full bg-slate-800/60 border border-slate-700 flex items-center justify-center">
          <GitBranch className="w-6 h-6 text-slate-500" />
        </div>
        <div>
          <p className="text-sm font-medium text-slate-400">
            No attack to map yet
          </p>
          <p className="text-xs text-slate-600 mt-1">
            Run a simulated attack — the map will show how the attacker moved
            through our fake systems.
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-3">
      {/* Legend */}
      <div className="flex flex-wrap items-center justify-between gap-3 panel-glass border border-cyan-400/20 rounded-lg px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-sm">
          <span className="flex items-center gap-2">
            <span className="inline-block w-6 h-[3px] rounded bg-cyan-400" />
            <span className="text-cyan-300">Caught on camera</span>
          </span>
          <span className="flex items-center gap-2">
            <span className="inline-block w-6 h-[3px] rounded border-t-2 border-dashed border-purple-400" />
            <span className="text-purple-300">Our best guess</span>
          </span>
          <span className="hidden md:flex items-center gap-3 text-xs text-slate-500">
            {NODE_KINDS.actor.icon} attacker
            <span>{NODE_KINDS.asset.icon} fake target</span>
            <span>{NODE_KINDS.canary.icon} bait</span>
            <span>{NODE_KINDS.objective.icon} goal</span>
          </span>
        </div>
        <span className="text-xs text-slate-500">
          Click any line to see the evidence
        </span>
      </div>

      {/* Graph canvas */}
      <div className="h-[480px] w-full rounded-xl border border-cyan-400/20 panel-glass overflow-hidden shadow-glow-soft">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          fitView
          fitViewOptions={{ padding: 0.15 }}
          minZoom={0.4}
          maxZoom={1.4}
          proOptions={{ hideAttribution: true }}
          onEdgeClick={(_, edge) => {
            const found = dedupeLookup(graph, edge.id) || null;
            setSelectedEdge(found);
          }}
          onPaneClick={() => setSelectedEdge(null)}
        >
          <Background color="rgba(56, 189, 248, 0.16)" gap={26} size={1.2} />
          <Controls
            showInteractive={false}
            style={{
              background: "#0f172a",
              border: "1px solid #1e293b",
              borderRadius: "8px",
            }}
          />
          {/* MiniMap removed — visual clutter for laymen */}
        </ReactFlow>
      </div>

      {/* Edge detail panel */}
      {selectedEdge && (
        <div className="rounded-lg border border-cyan-400/25 panel-glass p-4 space-y-2 shadow-glow-soft">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <span
                className={`px-2 py-0.5 rounded text-xs border ${
                  selectedEdge.provenance === "observed"
                    ? "bg-cyan-500/15 border-cyan-500/40 text-cyan-300"
                    : "bg-purple-500/15 border-purple-500/40 text-purple-300"
                }`}
              >
                {selectedEdge.provenance === "observed"
                  ? "Caught on camera"
                  : "Our best guess"}
              </span>
              <span className="text-slate-200 text-sm font-medium">
                {plainEdgeLabel(selectedEdge.relationship_type)}
              </span>
              {selectedEdge.confidence < 1 && (
                <span className="text-slate-500 text-xs">
                  confidence {Math.round(selectedEdge.confidence * 100)}%
                </span>
              )}
            </div>
            <button
              onClick={() => setSelectedEdge(null)}
              className="text-slate-500 hover:text-slate-200 text-xs"
            >
              ✕ close
            </button>
          </div>
          <p className="text-slate-300 leading-relaxed text-sm">
            {selectedEdge.explanation}
          </p>
          {selectedEdge.evidence_event_ids.length > 0 && (
            <Disclosure
              title={`Show evidence (${selectedEdge.evidence_event_ids.length} recorded event${selectedEdge.evidence_event_ids.length > 1 ? "s" : ""})`}
            >
              <div className="text-slate-500 font-mono text-xs">
                {selectedEdge.evidence_event_ids.join(", ")}
              </div>
            </Disclosure>
          )}
        </div>
      )}
    </div>
  );
}

// The rendered edge id matches the original graph edge (dedup keeps the first id).
function dedupeLookup(
  graph: BehaviouralGraphData,
  edgeId: string
): GraphEdge | undefined {
  return graph.edges.find((e) => e.id === edgeId);
}
