"use client";

import { useMemo, useState } from "react";
import {
  Background,
  Controls,
  Edge,
  MarkerType,
  MiniMap,
  Node,
  ReactFlow,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { GitBranch } from "lucide-react";

import type {
  BehaviouralGraph as BehaviouralGraphData,
  GraphEdge,
} from "@/lib/types";

const NODE_STYLES: Record<
  string,
  { bg: string; border: string; badge: string; glow: string }
> = {
  actor: {
    bg: "#171126",
    border: "#a855f7",
    badge: "THREAT ACTOR",
    glow: "#a855f722",
  },
  asset: {
    bg: "#091829",
    border: "#22d3ee",
    badge: "DECOY ASSET",
    glow: "#22d3ee22",
  },
  canary: {
    bg: "#271316",
    border: "#f43f5e",
    badge: "CANARY TRAP",
    glow: "#f43f5e22",
  },
  objective: {
    bg: "#1e1633",
    border: "#8b5cf6",
    badge: "INFERRED OBJECTIVE",
    glow: "#8b5cf622",
  },
  event: {
    bg: "#0f172a",
    border: "#38bdf8",
    badge: "EVENT",
    glow: "#38bdf822",
  },
  session: {
    bg: "#0f172a",
    border: "#64748b",
    badge: "SESSION",
    glow: "#64748b22",
  },
};

const COLUMN_ORDER = [
  "actor",
  "asset",
  "canary",
  "objective",
  "session",
  "event",
];

export function BehaviouralGraph({ graph }: { graph: BehaviouralGraphData }) {
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null);

  const { nodes, edges } = useMemo(() => {
    const grouped: Record<string, typeof graph.nodes> = {};
    for (const n of graph.nodes) {
      if (!grouped[n.node_type]) grouped[n.node_type] = [];
      grouped[n.node_type].push(n);
    }

    const rfNodes: Node[] = [];
    let colIdx = 0;

    for (const nType of COLUMN_ORDER) {
      const items = grouped[nType] || [];
      if (items.length === 0) continue;

      items.forEach((item, rowIdx) => {
        const style = NODE_STYLES[item.node_type] ?? NODE_STYLES.asset;
        rfNodes.push({
          id: item.id,
          position: { x: colIdx * 290 + 40, y: rowIdx * 140 + 40 },
          data: {
            node_type: item.node_type,
            label: (
              <div className="text-left">
                <div
                  className="text-[9px] font-mono uppercase tracking-widest opacity-80 mb-1"
                  style={{ color: style.border }}
                >
                  {style.badge}
                </div>
                <div className="text-xs font-semibold text-slate-100 leading-snug">
                  {item.label}
                </div>
              </div>
            ),
          },
          style: {
            background: style.bg,
            border: `1.5px solid ${style.border}`,
            borderRadius: "10px",
            padding: "10px 14px",
            width: 215,
            boxShadow: `0 0 24px ${style.glow}`,
            transition: "box-shadow 0.2s",
          },
        });
      });
      colIdx += 1;
    }

    const rfEdges: Edge[] = graph.edges.map((e) => {
      const isObserved = e.provenance === "observed";
      return {
        id: e.id,
        source: e.source,
        target: e.target,
        label: `${e.relationship_type.replace(/_/g, " ")} (${Math.round(e.confidence * 100)}%)`,
        animated: !isObserved,
        style: {
          stroke: isObserved ? "#22d3ee" : "#a855f7",
          strokeWidth: isObserved ? 2.2 : 1.8,
          strokeDasharray: isObserved ? undefined : "6 4",
        },
        labelStyle: {
          fill: isObserved ? "#67e8f9" : "#d8b4fe",
          fontSize: 10,
          fontFamily: "JetBrains Mono, ui-monospace, monospace",
        },
        labelBgStyle: {
          fill: "#060911",
          fillOpacity: 0.92,
        },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: isObserved ? "#22d3ee" : "#a855f7",
        },
      };
    });

    return { nodes: rfNodes, edges: rfEdges };
  }, [graph]);

  if (nodes.length === 0) {
    return (
      <div className="h-[440px] w-full rounded-xl border border-slate-800 bg-[#060911] flex flex-col items-center justify-center gap-4 text-center p-8">
        <div className="w-14 h-14 rounded-full bg-slate-800/60 border border-slate-700 flex items-center justify-center">
          <GitBranch className="w-6 h-6 text-slate-500" />
        </div>
        <div>
          <p className="text-sm font-medium text-slate-400">
            No behavioural graph data yet
          </p>
          <p className="text-xs text-slate-600 mt-1">
            Run an attack simulation or probe a live decoy endpoint. Graph
            edges will appear here as MIRAGE correlates attacker behaviour
            across deceptive assets.
          </p>
        </div>
        <div className="flex items-center gap-4 text-[11px] font-mono text-slate-600 mt-2">
          <span className="flex items-center gap-1.5">
            <span className="inline-block w-5 h-0.5 bg-cyan-700" />
            Observed
          </span>
          <span className="flex items-center gap-1.5">
            <span className="inline-block w-5 h-0.5 border-t border-dashed border-purple-700" />
            Inferred
          </span>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-3">
      {/* Legend */}
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs bg-[#0B1120] border border-slate-800/90 rounded-lg px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-5">
          <span className="flex items-center gap-2">
            <span className="inline-block w-6 h-0.5 bg-cyan-400" />
            <span className="text-cyan-300 font-mono">
              Solid Cyan = Observed Telemetry
            </span>
          </span>
          <span className="flex items-center gap-2">
            <span className="inline-block w-6 h-0.5 border-t-2 border-dashed border-purple-400" />
            <span className="text-purple-300 font-mono">
              Dashed Purple = Inferred Relationship
            </span>
          </span>
          <span className="flex items-center gap-2 text-slate-500 font-mono">
            {nodes.length} nodes · {edges.length} edges
          </span>
        </div>
        <span className="text-slate-500 font-mono text-[11px]">
          Click an edge to inspect evidence
        </span>
      </div>

      {/* Graph canvas */}
      <div className="h-[460px] w-full rounded-xl border border-slate-800 bg-[#060911] overflow-hidden">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          fitView
          fitViewOptions={{ padding: 0.15 }}
          onEdgeClick={(_, edge) => {
            const found = graph.edges.find((g) => g.id === edge.id) || null;
            setSelectedEdge(found);
          }}
          onPaneClick={() => setSelectedEdge(null)}
        >
          <Background color="#1e293b" gap={22} size={1} />
          <Controls
            style={{
              background: "#0f172a",
              border: "1px solid #1e293b",
              borderRadius: "8px",
            }}
          />
          <MiniMap
            nodeColor={(n) => {
              const type = String((n.data as Record<string, unknown>)?.node_type ?? "asset");
              return NODE_STYLES[type]?.border ?? "#22d3ee";
            }}
            nodeStrokeWidth={2}
            style={{
              background: "#0B1120",
              border: "1px solid #1e293b",
              borderRadius: "8px",
            }}
            maskColor="#06091188"
          />
        </ReactFlow>
      </div>

      {/* Edge detail panel */}
      {selectedEdge && (
        <div className="rounded-lg border border-slate-700 bg-[#0B1120] p-4 text-xs space-y-2">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3 font-mono">
              <span
                className={`px-2 py-0.5 rounded text-[10px] uppercase tracking-wider border ${
                  selectedEdge.provenance === "observed"
                    ? "bg-cyan-500/15 border-cyan-500/40 text-cyan-300"
                    : "bg-purple-500/15 border-purple-500/40 text-purple-300"
                }`}
              >
                {selectedEdge.provenance}
              </span>
              <span className="text-slate-300">
                {selectedEdge.relationship_type.replace(/_/g, " ")}
              </span>
              <span className="text-slate-500">
                confidence {Math.round(selectedEdge.confidence * 100)}%
              </span>
            </div>
            <button
              onClick={() => setSelectedEdge(null)}
              className="text-slate-500 hover:text-slate-200 font-mono text-[11px]"
            >
              ✕ close
            </button>
          </div>
          <p className="text-slate-300 leading-relaxed">
            {selectedEdge.explanation}
          </p>
          {selectedEdge.evidence_event_ids.length > 0 && (
            <div className="text-slate-500 font-mono">
              Evidence event IDs:{" "}
              <span className="text-cyan-400">
                {selectedEdge.evidence_event_ids.join(", ")}
              </span>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
