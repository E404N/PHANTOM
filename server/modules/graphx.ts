import type { IndicatorRecord, IndicatorRelationship } from '../types.ts';

export interface GraphNodeAnalytics {
  id: string;
  label: string;
  type: IndicatorRecord['type'];
  riskScore: number;
  riskLevel: IndicatorRecord['riskLevel'];
  degree: number;
  degreeCentrality: number;
  closenessCentrality: number;
  betweennessCentrality: number;
  componentId: number;
  isSample: boolean;
}

export interface GraphEdgeAnalytics {
  id: string;
  source: string;
  target: string;
  relationType: IndicatorRelationship['relationType'];
  confidence: number;
}

export function analyzeGraph(indicators: IndicatorRecord[], relationships: IndicatorRelationship[]) {
  const nodeMap = new Map<string, IndicatorRecord>();
  for (const ind of indicators) nodeMap.set(ind.id, ind);

  const validEdges = relationships.filter((r) => nodeMap.has(r.sourceId) && nodeMap.has(r.targetId));
  const adj = new Map<string, Set<string>>();
  for (const id of nodeMap.keys()) adj.set(id, new Set());
  for (const e of validEdges) {
    adj.get(e.sourceId)!.add(e.targetId);
    adj.get(e.targetId)!.add(e.sourceId);
  }

  const ids = [...nodeMap.keys()];
  const n = ids.length;

  // Connected components via BFS
  const componentMap = new Map<string, number>();
  let componentCount = 0;
  for (const id of ids) {
    if (componentMap.has(id)) continue;
    const queue = [id];
    componentMap.set(id, componentCount);
    while (queue.length > 0) {
      const curr = queue.shift()!;
      for (const next of adj.get(curr) ?? []) {
        if (!componentMap.has(next)) {
          componentMap.set(next, componentCount);
          queue.push(next);
        }
      }
    }
    componentCount++;
  }

  // Brandes betweenness centrality (unweighted undirected)
  const betweenness = new Map<string, number>();
  const closeness = new Map<string, number>();
  for (const id of ids) {
    betweenness.set(id, 0);
    closeness.set(id, 0);
  }

  for (const s of ids) {
    const stack: string[] = [];
    const pred = new Map<string, string[]>();
    const sigma = new Map<string, number>();
    const dist = new Map<string, number>();

    for (const v of ids) {
      pred.set(v, []);
      sigma.set(v, 0);
      dist.set(v, -1);
    }
    sigma.set(s, 1);
    dist.set(s, 0);

    const queue = [s];
    let distSum = 0;
    let reachable = 0;

    while (queue.length > 0) {
      const v = queue.shift()!;
      stack.push(v);
      const dv = dist.get(v)!;
      if (v !== s) {
        distSum += dv;
        reachable++;
      }
      for (const w of adj.get(v) ?? []) {
        if (dist.get(w)! < 0) {
          queue.push(w);
          dist.set(w, dv + 1);
        }
        if (dist.get(w) === dv + 1) {
          sigma.set(w, sigma.get(w)! + sigma.get(v)!);
          pred.get(w)!.push(v);
        }
      }
    }

    if (reachable > 0 && distSum > 0) {
      const cc = (reachable / distSum) * (n > 1 ? reachable / (n - 1) : 1);
      closeness.set(s, Number(cc.toFixed(3)));
    }

    const delta = new Map<string, number>();
    for (const v of ids) delta.set(v, 0);
    while (stack.length > 0) {
      const w = stack.pop()!;
      for (const v of pred.get(w)!) {
        const coeff = (sigma.get(v)! / Math.max(1, sigma.get(w)!)) * (1 + delta.get(w)!);
        delta.set(v, delta.get(v)! + coeff);
      }
      if (w !== s) {
        betweenness.set(w, betweenness.get(w)! + delta.get(w)!);
      }
    }
  }

  const normBetweenness = n > 2 ? (n - 1) * (n - 2) : 1;
  const nodes: GraphNodeAnalytics[] = ids.map((id) => {
    const ind = nodeMap.get(id)!;
    const deg = adj.get(id)?.size ?? 0;
    const degC = n > 1 ? Number((deg / (n - 1)).toFixed(3)) : 0;
    const betC = Number(((betweenness.get(id) ?? 0) / normBetweenness).toFixed(3));
    return {
      id,
      label: ind.value,
      type: ind.type,
      riskScore: ind.riskScore,
      riskLevel: ind.riskLevel,
      degree: deg,
      degreeCentrality: degC,
      closenessCentrality: closeness.get(id) ?? 0,
      betweennessCentrality: betC,
      componentId: componentMap.get(id) ?? 0,
      isSample: ind.isSample,
    };
  });

  const edges: GraphEdgeAnalytics[] = validEdges.map((e) => ({
    id: e.id,
    source: e.sourceId,
    target: e.targetId,
    relationType: e.relationType,
    confidence: e.confidence,
  }));

  return {
    nodes: nodes.sort((a, b) => b.degree - a.degree || b.riskScore - a.riskScore),
    edges,
    summary: {
      nodeCount: nodes.length,
      edgeCount: edges.length,
      componentCount,
      density: n > 1 ? Number(((2 * edges.length) / (n * (n - 1))).toFixed(3)) : 0,
    },
  };
}
