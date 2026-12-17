// Draws the shared program's graph from the JSON the page embeds: each agent a box in its column, the entry agent's
// first, and each edge a line from one box to another. Every name, role and model is set as text, never as markup.
(() => {
  const svgNs = 'http://www.w3.org/2000/svg';
  const boxWidth = 180;
  const boxHeight = 48;
  const columnGap = 60;
  const rowGap = 24;

  function element(name, attributes) {
    const made = document.createElementNS(svgNs, name);
    for (const [key, value] of Object.entries(attributes)) made.setAttribute(key, String(value));
    return made;
  }

  function drawProgramShareGraph() {
    const data = document.getElementById('program-share-graph-data');
    const drawing = document.querySelector('.program-share-graph__drawing');
    if (!data || !drawing) return;
    let graph;
    try {
      graph = JSON.parse(data.textContent);
    } catch {
      return;
    }
    const agents = Array.isArray(graph.agents) ? graph.agents : [];
    const edges = Array.isArray(graph.edges) ? graph.edges : [];
    const places = new Map();
    const rows = new Map();
    for (const agent of agents) {
      const column = Number.isInteger(agent.column) ? agent.column : 0;
      const row = rows.get(column) ?? 0;
      rows.set(column, row + 1);
      places.set(agent.name, {
        x: column * (boxWidth + columnGap),
        y: row * (boxHeight + rowGap),
      });
    }
    let width = 0;
    let height = 0;
    for (const place of places.values()) {
      width = Math.max(width, place.x + boxWidth);
      height = Math.max(height, place.y + boxHeight);
    }
    const svg = element('svg', {viewBox: `0 0 ${width + 2} ${height + 2}`, role: 'img'});
    for (const edge of edges) {
      const from = places.get(edge.from);
      const to = places.get(edge.to);
      if (!from || !to) continue;
      svg.append(element('line', {
        x1: from.x + boxWidth, y1: from.y + boxHeight / 2,
        x2: to.x, y2: to.y + boxHeight / 2,
        'stroke-dasharray': edge.kind === 'messages' ? '4 3' : 'none',
      }));
    }
    for (const agent of agents) {
      const place = places.get(agent.name);
      const group = element('g', {transform: `translate(${place.x + 1} ${place.y + 1})`});
      group.append(element('rect', {width: boxWidth, height: boxHeight, rx: 6, 'stroke-width': agent.entry ? 2 : 1}));
      const name = element('text', {x: 8, y: 18});
      name.textContent = String(agent.name ?? '');
      const detail = element('text', {x: 8, y: 36});
      detail.textContent = [agent.role, agent.model].filter(Boolean).map(String).join(' · ');
      group.append(name, detail);
      svg.append(group);
    }
    drawing.replaceChildren(svg);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', drawProgramShareGraph, {once: true});
  } else {
    drawProgramShareGraph();
  }
})();
