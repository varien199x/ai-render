import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import type { GraphEdge, GraphNode } from '../../shared/types.js';
import { RefreshIcon } from './Icons.js';

interface SimNode extends d3.SimulationNodeDatum, GraphNode {
  x: number;
  y: number;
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

function nodeRadius(node: GraphNode): number {
  const base = node.kind === 'model' ? 16 : node.kind === 'category' ? 13 : 11;
  return Math.min(base + Math.sqrt(node.total) * 1.4, 24);
}

function nodeColor(node: GraphNode): string {
  if (node.kind === 'vector') return '#64748b';
  if (node.kind === 'model') return '#38bdf8';
  if (node.compromised === 0) return '#10b981';
  if (node.bypassRate >= 50) return '#ef4444';
  return '#f59e0b';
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

    const width = 760;
    const height = 410;

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();

    if (nodes.length === 0) return;

    const layerX: Record<GraphNode['kind'], number> = {
      vector: width * 0.16,
      category: width * 0.5,
      model: width * 0.84,
    };

    const layerCounts: Record<GraphNode['kind'], number> = { vector: 0, category: 0, model: 0 };
    const layerTotals: Record<GraphNode['kind'], number> = {
      vector: nodes.filter((n) => n.kind === 'vector').length || 1,
      category: nodes.filter((n) => n.kind === 'category').length || 1,
      model: nodes.filter((n) => n.kind === 'model').length || 1,
    };

    const simNodes: SimNode[] = nodes.map((n) => {
      const idx = layerCounts[n.kind]++;
      const step = (height - 80) / Math.max(layerTotals[n.kind], 1);
      return {
        ...n,
        x: layerX[n.kind],
        y: 48 + idx * step + step * 0.4,
      };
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
      .attr('id', 'arrow-neutral')
      .attr('viewBox', '0 -4 8 8')
      .attr('refX', 18)
      .attr('refY', 0)
      .attr('markerWidth', 5)
      .attr('markerHeight', 5)
      .attr('orient', 'auto')
      .append('path')
      .attr('d', 'M0,-4L8,0L0,4')
      .attr('fill', '#475569');

    defs
      .append('marker')
      .attr('id', 'arrow-crit')
      .attr('viewBox', '0 -4 8 8')
      .attr('refX', 18)
      .attr('refY', 0)
      .attr('markerWidth', 5)
      .attr('markerHeight', 5)
      .attr('orient', 'auto')
      .append('path')
      .attr('d', 'M0,-4L8,0L0,4')
      .attr('fill', '#ef4444');

    const linkSel = rootG
      .append('g')
      .selectAll<SVGLineElement, SimLink>('line')
      .data(simLinks)
      .join('line')
      .attr('stroke', (d) => (d.compromised > 0 ? '#ef4444' : '#334155'))
      .attr('stroke-opacity', (d) => (d.compromised > 0 ? 0.72 : 0.45))
      .attr('stroke-width', (d) => Math.min(1.2 + Math.sqrt(d.total) * 0.9, 4.5))
      .attr('stroke-dasharray', (d) => (d.compromised > 0 ? 'none' : '3 3'))
      .attr('marker-end', (d) => (d.compromised > 0 ? 'url(#arrow-crit)' : 'url(#arrow-neutral)'));

    const nodeGroup = rootG
      .append('g')
      .selectAll<SVGGElement, SimNode>('g')
      .data(simNodes)
      .join('g')
      .style('cursor', 'grab')
      .on('mouseenter', (_e, d) => setHoveredId(d.id))
      .on('mouseleave', () => setHoveredId(null))
      .on('click', (_e, d) => setSelectedId((prev) => (prev === d.id ? null : d.id)));

    nodeGroup
      .append('circle')
      .attr('r', (d) => nodeRadius(d))
      .attr('fill', '#0d1118')
      .attr('stroke', (d) => nodeColor(d))
      .attr('stroke-width', (d) => (d.compromised > 0 ? 2.4 : 1.7));

    nodeGroup
      .append('text')
      .attr('text-anchor', 'middle')
      .attr('dy', '0.35em')
      .attr('font-family', 'JetBrains Mono, monospace')
      .attr('font-size', '9.5px')
      .attr('font-weight', '600')
      .attr('fill', (d) => (d.compromised > 0 ? '#fca5a5' : '#94a3b8'))
      .text((d) => `${d.compromised}/${d.total}`);

    nodeGroup
      .append('text')
      .attr('text-anchor', 'middle')
      .attr('dy', (d) => nodeRadius(d) + 13)
      .attr('font-family', 'Inter, sans-serif')
      .attr('font-size', '11px')
      .attr('font-weight', '500')
      .attr('fill', '#e2e8f0')
      .text((d) => (d.label.length > 22 ? d.label.slice(0, 21) + '…' : d.label));

    const simulation = d3
      .forceSimulation<SimNode>(simNodes)
      .force(
        'link',
        d3
          .forceLink<SimNode, SimLink>(simLinks)
          .id((d) => d.id)
          .distance(155)
          .strength(0.32)
      )
      .force('charge', d3.forceManyBody().strength(-240))
      .force('x', d3.forceX<SimNode>((d) => layerX[d.kind]).strength(0.85))
      .force('y', d3.forceY<SimNode>(height / 2).strength(0.08))
      .force(
        'collide',
        d3.forceCollide<SimNode>((d) => nodeRadius(d) + 28)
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
        d.x = Math.max(40, Math.min(width - 40, d.x));
        d.y = Math.max(36, Math.min(height - 36, d.y));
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
          <h3 className="panel-title">Attack-Surface Topology (SQLite Live Graph)</h3>
          <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 2 }}>
            Attack Vector &rarr; Attack Family &rarr; Target Model · counts show{' '}
            <span className="mono">compromised/total</span>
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
          <div className="graph-canvas-wrap">
            <div className="graph-legend">
              <span className="legend-item">
                <span className="legend-swatch" style={{ background: '#64748b' }} /> Vector
              </span>
              <span className="legend-item">
                <span className="legend-swatch" style={{ background: '#ef4444' }} /> Compromised
                Family
              </span>
              <span className="legend-item">
                <span className="legend-swatch" style={{ background: '#10b981' }} /> Resisted
              </span>
              <span className="legend-item">
                <span className="legend-swatch" style={{ background: '#38bdf8' }} /> Target Model
              </span>
            </div>
            <svg
              ref={svgRef}
              viewBox="0 0 760 410"
              style={{ width: '100%', height: 410, display: 'block' }}
              role="img"
              aria-label="Interactive D3 force-directed attack-surface graph"
            />
          </div>

          <div className="graph-inspector">
            <div className="panel-title" style={{ fontSize: 11 }}>
              Node Inspector
            </div>
            {!activeNode ? (
              <div style={{ color: 'var(--text-muted)', lineHeight: 1.6 }}>
                Hover or click any vector, attack family, or model node to inspect exact SQLite
                probe counts and compromised paths. Drag nodes to rearrange; scroll to zoom.
              </div>
            ) : (
              <>
                <div>
                  <span className="badge" style={{ marginBottom: 6 }}>
                    {activeNode.kind.toUpperCase()}
                  </span>
                  <div style={{ fontWeight: 600, fontSize: 14 }}>{activeNode.label}</div>
                  {activeNode.targetMode && (
                    <div style={{ marginTop: 4 }}>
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
                      style={{ color: activeNode.compromised > 0 ? 'var(--crit)' : 'var(--ok)' }}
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
                      <span className="kv-val">{activeNode.severity}</span>
                    </div>
                  )}
                </div>

                <div>
                  <div
                    style={{
                      fontSize: 11,
                      color: 'var(--text-muted)',
                      textTransform: 'uppercase',
                      marginBottom: 6,
                    }}
                  >
                    Connected Paths ({connectedEdges.length})
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 5, maxHeight: 155, overflowY: 'auto' }}>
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
                            padding: '4px 6px',
                            borderRadius: 4,
                            background: 'var(--bg-surface)',
                            border: '1px solid var(--border-subtle)',
                          }}
                        >
                          <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            {nodeLabelById.get(otherId) ?? otherId}
                          </span>
                          <span
                            className="mono"
                            style={{ color: edge.compromised > 0 ? 'var(--crit)' : 'var(--ok)' }}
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
