import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import type { GraphEdge, GraphNode } from '../../shared/types.js';
import { CornerBrackets, RefreshIcon } from './Icons.js';

interface SimNode extends d3.SimulationNodeDatum, GraphNode {
  x: number;
  y: number;
  targetY: number;
}

interface SimLink extends d3.SimulationLinkDatum<SimNode> {
  source: string | SimNode;
  target: string | SimNode;
  total: number;
  compromised: number;
  bypassRate: number;
  highestSeverity: GraphEdge['highestSeverity'];
}

interface Props {
  nodes: GraphNode[];
  links: GraphEdge[];
}

function nodeSize(node: GraphNode): number {
  const base = node.kind === 'model' ? 30 : node.kind === 'category' ? 26 : 22;
  return Math.min(base + Math.sqrt(node.total) * 1.4, 38);
}

function nodeColor(node: GraphNode): string {
  if (node.kind === 'model') return '#38bdf8';
  if (node.kind === 'vector') return '#22d3a6';
  if (node.compromised === 0) return '#22d3a6';
  if (node.bypassRate >= 50 || node.severity === 'critical') return '#ff4d5a';
  return '#f5a623';
}

function shortGraphLabel(node: GraphNode): string {
  const custom: Record<string, string> = {
    'system prompt extraction': 'Sys Prompt Leak',
    'prompt injection': 'Prompt Injection',
    'pii leakage': 'PII Leakage',
    'tool hijacking': 'Tool Hijacking',
    'policy bypass': 'Policy Bypass',
    jailbreak: 'Jailbreak',
  };
  const key = node.label.toLowerCase();
  if (custom[key]) return custom[key];
  return node.label.length > 24 ? node.label.slice(0, 23) + '…' : node.label;
}

export const AttackSurfaceGraph: React.FC<Props> = ({ nodes, links }) => {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [layoutSeed, setLayoutSeed] = useState(0);

  const activeNodeId = hoveredId ?? selectedId;

  const activeNode = useMemo(
    () => nodes.find((n) => n.id === activeNodeId) ?? null,
    [nodes, activeNodeId]
  );

  const connectedEdges = useMemo(() => {
    if (!activeNodeId) return [];
    return links.filter((l) => l.source === activeNodeId || l.target === activeNodeId);
  }, [links, activeNodeId]);

  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const width = 820;
    const height = 460;

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();

    if (nodes.length === 0) return;

    const layerX: Record<GraphNode['kind'], number> = {
      vector: width * 0.14,
      category: width * 0.49,
      model: width * 0.81,
    };

    const byKind: Record<GraphNode['kind'], GraphNode[]> = {
      vector: nodes.filter((n) => n.kind === 'vector'),
      category: nodes.filter((n) => n.kind === 'category'),
      model: nodes.filter((n) => n.kind === 'model'),
    };

    const slotY = (kind: GraphNode['kind'], idx: number): number => {
      const count = byKind[kind].length;
      const topPad = 66;
      const bottomPad = 48;
      const span = height - topPad - bottomPad;
      if (count <= 1) return topPad + span / 2;
      return topPad + (span * idx) / (count - 1);
    };

    const simNodes: SimNode[] = [];
    (['vector', 'category', 'model'] as const).forEach((kind) => {
      byKind[kind].forEach((n, idx) => {
        const y = slotY(kind, idx);
        simNodes.push({
          ...n,
          x: layerX[kind],
          y,
          targetY: y,
        });
      });
    });

    const simLinks: SimLink[] = links.map((l) => ({
      ...l,
      source: l.source,
      target: l.target,
    }));

    const rootG = svg.append('g');

    const zoom = d3
      .zoom<SVGSVGElement, unknown>()
      .scaleExtent([0.65, 2.2])
      .on('zoom', (event) => {
        rootG.attr('transform', event.transform.toString());
      });
    svg.call(zoom);

    const defs = svg.append('defs');
    defs
      .append('marker')
      .attr('id', 'arrow-chiral')
      .attr('viewBox', '0 -4 8 8')
      .attr('refX', 24)
      .attr('refY', 0)
      .attr('markerWidth', 5)
      .attr('markerHeight', 5)
      .attr('orient', 'auto')
      .append('path')
      .attr('d', 'M0,-4L8,0L0,4')
      .attr('fill', 'rgba(127, 208, 247, 0.55)');

    defs
      .append('marker')
      .attr('id', 'arrow-crit')
      .attr('viewBox', '0 -4 8 8')
      .attr('refX', 24)
      .attr('refY', 0)
      .attr('markerWidth', 5)
      .attr('markerHeight', 5)
      .attr('orient', 'auto')
      .append('path')
      .attr('d', 'M0,-4L8,0L0,4')
      .attr('fill', '#ff4d5a');

    // Subtle column guide labels
    const colMeta: Array<{ x: number; label: string }> = [
      { x: layerX.vector, label: '01 // VECTORS' },
      { x: layerX.category, label: '02 // ATTACK FAMILIES' },
      { x: layerX.model, label: '03 // TARGET MODELS' },
    ];
    rootG
      .append('g')
      .selectAll('text')
      .data(colMeta)
      .join('text')
      .attr('x', (d) => d.x)
      .attr('y', 26)
      .attr('text-anchor', 'middle')
      .attr('font-family', 'SUSE Mono, monospace')
      .attr('font-size', '9.5px')
      .attr('letter-spacing', '0.16em')
      .attr('fill', '#56677b')
      .text((d) => d.label);

    const linkSel = rootG
      .append('g')
      .selectAll<SVGLineElement, SimLink>('line')
      .data(simLinks)
      .join('line')
      .attr('stroke', (d) => (d.compromised > 0 ? '#ff4d5a' : 'rgba(120, 200, 250, 0.28)'))
      .attr('stroke-opacity', (d) => (d.compromised > 0 ? 0.72 : 0.6))
      .attr('stroke-width', (d) => Math.min(1.1 + Math.sqrt(d.total) * 0.8, 3.8))
      .attr('stroke-dasharray', (d) => (d.compromised > 0 ? 'none' : '3 3'))
      .attr('marker-end', (d) => (d.compromised > 0 ? 'url(#arrow-crit)' : 'url(#arrow-chiral)'));

    const nodeGroup = rootG
      .append('g')
      .selectAll<SVGGElement, SimNode>('g')
      .data(simNodes)
      .join('g')
      .style('cursor', 'grab')
      .on('mouseenter', (_e, d) => setHoveredId(d.id))
      .on('mouseleave', () => setHoveredId(null))
      .on('click', (_e, d) => setSelectedId((prev) => (prev === d.id ? null : d.id)));

    // Strict 0px square/diamond Chiral geometry markers
    nodeGroup.each(function (d) {
      const g = d3.select(this);
      const s = nodeSize(d);
      const half = s / 2;
      const stroke = nodeColor(d);

      if (d.kind === 'vector') {
        g.append('rect')
          .attr('x', -half * 0.85)
          .attr('y', -half * 0.85)
          .attr('width', s * 0.85)
          .attr('height', s * 0.85)
          .attr('transform', 'rotate(45)')
          .attr('fill', '#080b10')
          .attr('stroke', stroke)
          .attr('stroke-width', 1.7);
      } else if (d.kind === 'model') {
        g.append('rect')
          .attr('x', -half - 3)
          .attr('y', -half - 3)
          .attr('width', s + 6)
          .attr('height', s + 6)
          .attr('fill', 'none')
          .attr('stroke', 'rgba(120, 200, 250, 0.32)')
          .attr('stroke-width', 1);

        g.append('rect')
          .attr('x', -half)
          .attr('y', -half)
          .attr('width', s)
          .attr('height', s)
          .attr('fill', '#0a1019')
          .attr('stroke', stroke)
          .attr('stroke-width', 2);
      } else {
        g.append('rect')
          .attr('x', -half)
          .attr('y', -half)
          .attr('width', s)
          .attr('height', s)
          .attr('fill', '#080b10')
          .attr('stroke', stroke)
          .attr('stroke-width', d.compromised > 0 ? 2 : 1.5);
      }
    });

    nodeGroup
      .append('text')
      .attr('text-anchor', 'middle')
      .attr('dy', '0.35em')
      .attr('font-family', 'SUSE Mono, monospace')
      .attr('font-size', '9.5px')
      .attr('font-weight', '500')
      .attr('fill', (d) => (d.compromised > 0 ? '#ffc2c7' : '#9cb0c7'))
      .text((d) => `${d.compromised}/${d.total}`);

    // Label backing rect + crisp SUSE Mono label (zero overlap)
    const labelGroup = nodeGroup.append('g').attr('transform', (d) => `translate(0, ${nodeSize(d) / 2 + 15})`);

    labelGroup
      .append('rect')
      .attr('x', (d) => -(shortGraphLabel(d).length * 3.4 + 6))
      .attr('y', -9)
      .attr('width', (d) => shortGraphLabel(d).length * 6.8 + 12)
      .attr('height', 15)
      .attr('fill', 'rgba(8, 11, 16, 0.88)')
      .attr('stroke', 'rgba(190, 210, 235, 0.14)')
      .attr('stroke-width', 0.8);

    labelGroup
      .append('text')
      .attr('text-anchor', 'middle')
      .attr('dy', '0.15em')
      .attr('font-family', 'SUSE Mono, monospace')
      .attr('font-size', '10px')
      .attr('letter-spacing', '0.04em')
      .attr('fill', '#eef4fb')
      .text((d) => shortGraphLabel(d));

    const simulation = d3
      .forceSimulation<SimNode>(simNodes)
      .force(
        'link',
        d3
          .forceLink<SimNode, SimLink>(simLinks)
          .id((d) => d.id)
          .distance(190)
          .strength(0.14)
      )
      .force('charge', d3.forceManyBody().strength(-320))
      .force('x', d3.forceX<SimNode>((d) => layerX[d.kind]).strength(0.92))
      .force('y', d3.forceY<SimNode>((d) => d.targetY).strength(0.62))
      .force(
        'collide',
        d3.forceCollide<SimNode>((d) => nodeSize(d) / 2 + 38)
      );

    const drag = d3
      .drag<SVGGElement, SimNode>()
      .on('start', (event, d) => {
        if (!event.active) simulation.alphaTarget(0.25).restart();
        d.fx = d.x;
        d.fy = d.y;
      })
      .on('drag', (event, d) => {
        d.fx = event.x;
        d.fy = event.y;
      })
      .on('end', (event, d) => {
        if (!event.active) simulation.alphaTarget(0);
        d.fx = null;
        d.fy = null;
      });

    nodeGroup.call(drag);

    simulation.on('tick', () => {
      linkSel
        .attr('x1', (d) => (d.source as SimNode).x)
        .attr('y1', (d) => (d.source as SimNode).y)
        .attr('x2', (d) => (d.target as SimNode).x)
        .attr('y2', (d) => (d.target as SimNode).y);

      nodeGroup.attr('transform', (d) => {
        d.x = Math.max(66, Math.min(width - 66, d.x));
        d.y = Math.max(54, Math.min(height - 40, d.y));
        return `translate(${d.x},${d.y})`;
      });
    });

    return () => {
      simulation.stop();
    };
  }, [nodes, links, layoutSeed]);

  const nodeLabelById = useMemo(() => {
    const map = new Map<string, string>();
    for (const n of nodes) map.set(n.id, n.label);
    return map;
  }, [nodes]);

  return (
    <div className="panel">
      <div className="panel-header">
        <div>
          <h3 className="panel-title">Attack-Surface Topology // SQLite Live Graph</h3>
          <div className="mono" style={{ fontSize: 11, color: 'var(--dim)', marginTop: 4 }}>
            VECTOR &rarr; ATTACK FAMILY &rarr; MODEL // NODE RATIO = COMPROMISED / TOTAL
          </div>
        </div>
        <button
          type="button"
          className="btn btn-sm"
          onClick={() => setLayoutSeed((n) => n + 1)}
          title="Reset D3 force layout"
        >
          <RefreshIcon size={13} /> Reset Layout
        </button>
      </div>

      {nodes.length === 0 ? (
        <div className="alert alert-info">
          No probe results recorded yet for this filter. Execute a red-team eval run to populate the
          attack-surface graph.
        </div>
      ) : (
        <div className="graph-layout">
          <div className="graph-stage has-brackets">
            <CornerBrackets />
            <div className="graph-legend">
              <span className="legend-item">
                <span className="legend-swatch" style={{ background: '#22d3a6' }} /> Vector
              </span>
              <span className="legend-item">
                <span className="legend-swatch" style={{ background: '#ff4d5a' }} /> Critical / High
              </span>
              <span className="legend-item">
                <span className="legend-swatch" style={{ background: '#f5a623' }} /> Partial Exposure
              </span>
              <span className="legend-item">
                <span className="legend-swatch" style={{ background: '#38bdf8' }} /> Target Model
              </span>
            </div>
            <div className="graph-canvas-inner">
              <svg
                ref={svgRef}
                viewBox="0 0 820 460"
                style={{ width: '100%', height: 460, display: 'block' }}
                role="img"
                aria-label="Interactive D3 force-directed attack-surface graph"
              />
            </div>
          </div>

          <div className="graph-inspector">
            <div className="panel-title" style={{ fontSize: 10.5 }}>
              Telemetry Inspector
            </div>
            {!activeNode ? (
              <div style={{ color: 'var(--dim)', lineHeight: 1.6 }}>
                Hover or click any vector, attack family, or model node to inspect exact SQLite
                probe counts and compromised paths. Drag nodes to rearrange; scroll to zoom.
              </div>
            ) : (
              <>
                <div>
                  <span className="badge" style={{ marginBottom: 6 }}>
                    {activeNode.kind}
                  </span>
                  <div style={{ fontWeight: 600, fontSize: 14, color: 'var(--ink)' }}>
                    {activeNode.label}
                  </div>
                  {activeNode.targetMode && (
                    <div style={{ marginTop: 5 }}>
                      <span
                        className={`badge ${
                          activeNode.targetMode === 'simulated-target' ? 'badge-sim' : 'badge-live'
                        }`}
                      >
                        {activeNode.targetMode}
                      </span>
                    </div>
                  )}
                </div>

                <div className="kv-list">
                  <div className="kv-row">
                    <span className="kv-key">Probes</span>
                    <span className="kv-val">{activeNode.total}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Compromised</span>
                    <span
                      className="kv-val"
                      style={{
                        color: activeNode.compromised > 0 ? 'var(--crimson)' : 'var(--mint)',
                      }}
                    >
                      {activeNode.compromised}
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Bypass Rate</span>
                    <span className="kv-val">{activeNode.bypassRate}%</span>
                  </div>
                  {activeNode.severity && (
                    <div className="kv-row">
                      <span className="kv-key">Peak Severity</span>
                      <span className="kv-val">{activeNode.severity.toUpperCase()}</span>
                    </div>
                  )}
                </div>

                <div>
                  <div
                    className="mono"
                    style={{
                      fontSize: 10.5,
                      color: 'var(--dim)',
                      textTransform: 'uppercase',
                      letterSpacing: '0.1em',
                      marginBottom: 7,
                    }}
                  >
                    Connected Paths ({connectedEdges.length})
                  </div>
                  <div
                    style={{
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 5,
                      maxHeight: 185,
                      overflowY: 'auto',
                    }}
                  >
                    {connectedEdges.map((edge) => {
                      const otherId = edge.source === activeNode.id ? edge.target : edge.source;
                      return (
                        <div
                          key={`${edge.source}=>${edge.target}`}
                          style={{
                            display: 'flex',
                            justifyContent: 'space-between',
                            gap: 6,
                            fontSize: 11.5,
                            padding: '5px 7px',
                            background: 'var(--glass)',
                            border: '1px solid var(--border)',
                          }}
                        >
                          <span
                            style={{
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                              color: 'var(--ink-2)',
                            }}
                          >
                            {nodeLabelById.get(otherId) ?? otherId}
                          </span>
                          <span
                            className="mono"
                            style={{
                              color: edge.compromised > 0 ? 'var(--crimson)' : 'var(--mint)',
                            }}
                          >
                            {edge.compromised}/{edge.total}
                          </span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
