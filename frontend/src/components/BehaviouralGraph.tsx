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

import type { BehaviouralGraph as BehaviouralGraphData, GraphEdge } from "@/lib/types";

const NODE_COLORS: Record<string, { bg: string; border: string; badge: string }> = {
  actor: { bg: "#171126", border: "#a855f7", badge: "THREAT ACTOR" },
  asset: { bg: "#091829", border: "#22d3ee", badge: "DECOY ASSET" },
  canary: { bg: "#271316", border: "#f43f5e", badge: "CANARY TRAP" },
  objective: { bg: "#1e1633", border: "#8b5cf6", badge: "INFERRED OBJECTIVE" },
  event: { bg: "#0f172a", border: "#38bdf8", badge: "EVENT" },
  session: { bg: "#0f172a", border: "#64748b", badge: "SESSION" },
};

export function BehaviouralGraph({ graph }: { graph: BehaviouralGraphData }) {
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null);

  const { nodes, edges } = useMemo(() => {
    const groupedByType: Record<string, typeof graph.nodes> = {};
    for (const n of graph.nodes) {
      if (!groupedByType[n.node_type]) groupedByType[n.node_type] = [];
      groupedByType[n.node_type].push(n);
    }

    const columnOrder = ["actor", "asset", "canary", "objective", "session", "event"];
    const rfNodes: Node[] = [];

    let colIdx = 0;
    for (const nType of columnOrder) {
      const items = groupedByType[nType] || [];
      if (items.length === 0) continue;
      items.forEach((item, rowIdx) => {
        const style = NODE_COLORS[item.node_type] || NODE_COLORS.asset;
        rfNodes.push({
          id: item.id,
          position: { x: colIdx * 280 + 40, y: rowIdx * 130 + 40 },
          data: {
            label: (
              <div className="text-left">
                <div className="text-[9px] font-mono uppercase tracking-widest opacity-80 mb-1" style={{ color: style.border }}>
                  {style.badge}
                </div>
                <div className="text-xs font-semibold text-slate-100 leading-snug">{item.label}</div>
              </div>
            ),
          },
          style: {
            background: style.bg,
            border: `1.5px solid ${style.border}`,
            borderRadius: "10px",
            padding: "10px 14px",
            width: 210,
            boxShadow: `0 0 18px ${style.border}22`,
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
          fontFamily: "JetBrains Mono, monospace",
        },
        labelBgStyle: {
          fill: "#060911",
          fillOpacity: 0.9,
        },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: isObserved ? "#22d3ee" : "#a855f7",
        },
      };
    });

    return { nodes: rfNodes, edges: rfEdges };
  }, [graph]);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400 bg-[#0B1120] border border-slate-800/90 rounded-lg px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-5">
          <span className="flex items-center gap-2">
            <span className="inline-block w-6 h-0.5 bg-cyan-400" />
            <span className="text-cyan-300 font-mono">Solid Cyan = Observed Telemetry</span>
          </span>
          <span className="flex items-center gap-2">
            <span className="inline-block w-6 h-0.5 border-t-2 border-dashed border-purple-400" />
            <span className="text-purple-300 font-mono">Dashed Purple = Inferred Relationship</span>
          </span>
        </div>
        <span className="text-slate-500 font-mono">Click any edge to inspect evidence IDs</span>
      </div>

      <div className="h-[440px] w-full rounded-xl border border-slate-800 bg-[#060911] overflow-hidden">
        {nodes.length === 0 ? (
          <div className="h-full flex items-center justify-center text-sm text-slate-500">
            No behavioural graph edges recorded yet. Run a scenario or probe a decoy asset.
          </div>
        ) : (
          <ReactFlow
            nodes={nodes}
            edges={edges}
            fitView
            onEdgeClick={(_, edge) => {
              const found = graph.edges.find((g) => g.id === edge.id) || null;
              setSelectedEdge(found);
            }}
          >
            <Background color="#1e293b" gap={22} size={1} />
            <Controls />
          </ReactFlow>
        )}
      </div>

      {selectedEdge && (
        <div className="rounded-lg border border-slate-800 bg-[#0B1120] p-4 text-xs space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="font-mono uppercase tracking-wider text-slate-300">
              Edge Provenance:{" "}
              <span className={selectedEdge.provenance === "observed" ? "text-cyan-400" : "text-purple-400"}>
                {selectedEdge.provenance}
              </span>{" "}
              · Confidence {Math.round(selectedEdge.confidence * 100)}%
            </span>
            <button
              onClick={() => setSelectedEdge(null)}
              className="text-slate-500 hover:text-slate-200 font-mono"
            >
              [close]
            </button>
          </div>
          <p className="text-slate-300">{selectedEdge.explanation}</p>
          <div className="text-slate-400 font-mono">
            Evidence Event IDs: {selectedEdge.evidence_event_ids.join(", ") || "None"}
          </div>
        </div>
      )}
    </div>
  );
}
