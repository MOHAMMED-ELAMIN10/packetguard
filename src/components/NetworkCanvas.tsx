import { useEffect, useRef } from 'react';
import { engine } from '../engine/engineInstance';
import type { LivePacket } from '../engine/SimulationEngine';
import type { NetworkLink, NetworkNode, NodeType } from '../types/network';
import { useGame } from '../store/gameStore';
import { PACKET_COLORS, STATUS_COLORS } from './theme';

const NODE_R = 24;
const PAD_X = 70;
const PAD_TOP = 56;
const PAD_BOTTOM = 78;

type Hover = { type: 'packet'; id: number } | { type: 'node'; id: string } | null;

function nodePos(n: NetworkNode, w: number, h: number): [number, number] {
  return [PAD_X + n.x * (w - PAD_X * 2), PAD_TOP + n.y * (h - PAD_TOP - PAD_BOTTOM)];
}

/* ---------------------------------------------------------------------- */
/* Procedural node icons                                                   */
/* ---------------------------------------------------------------------- */

function drawIcon(ctx: CanvasRenderingContext2D, type: NodeType, x: number, y: number, color: string): void {
  ctx.save();
  ctx.translate(x, y);
  ctx.strokeStyle = color;
  ctx.fillStyle = color;
  ctx.lineWidth = 1.8;
  ctx.lineCap = 'round';
  ctx.lineJoin = 'round';
  const rr = (rx: number, ry: number, rw: number, rh: number, r: number) => {
    ctx.beginPath();
    ctx.roundRect(rx, ry, rw, rh, r);
  };
  switch (type) {
    case 'client':
    case 'laptop': {
      rr(-9, -8, 18, 12, 2);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(-12, 7);
      ctx.lineTo(12, 7);
      ctx.stroke();
      break;
    }
    case 'workstation': {
      rr(-10, -9, 20, 13, 2);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(0, 4);
      ctx.lineTo(0, 8);
      ctx.moveTo(-5, 9);
      ctx.lineTo(5, 9);
      ctx.stroke();
      break;
    }
    case 'router': {
      ctx.beginPath();
      ctx.arc(0, 0, 10, 0, Math.PI * 2);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(-6, -2);
      ctx.lineTo(6, -2);
      ctx.lineTo(3, -5);
      ctx.moveTo(6, 2);
      ctx.lineTo(-6, 2);
      ctx.lineTo(-3, 5);
      ctx.stroke();
      break;
    }
    case 'firewall': {
      rr(-10, -9, 20, 18, 2);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(-10, -3);
      ctx.lineTo(10, -3);
      ctx.moveTo(-10, 3);
      ctx.lineTo(10, 3);
      ctx.moveTo(-3, -9);
      ctx.lineTo(-3, -3);
      ctx.moveTo(4, -3);
      ctx.lineTo(4, 3);
      ctx.moveTo(-3, 3);
      ctx.lineTo(-3, 9);
      ctx.stroke();
      break;
    }
    case 'switch': {
      rr(-11, -5, 22, 10, 2);
      ctx.stroke();
      for (let i = -7; i <= 7; i += 4.6) ctx.fillRect(i - 1, -1.2, 2.2, 2.4);
      break;
    }
    case 'ap': {
      for (const r of [4, 8, 12]) {
        ctx.beginPath();
        ctx.arc(0, 5, r, Math.PI * 1.2, Math.PI * 1.8);
        ctx.stroke();
      }
      ctx.beginPath();
      ctx.arc(0, 5, 1.8, 0, Math.PI * 2);
      ctx.fill();
      break;
    }
    case 'dns': {
      ctx.beginPath();
      ctx.arc(0, 0, 10, 0, Math.PI * 2);
      ctx.stroke();
      ctx.beginPath();
      ctx.ellipse(0, 0, 4.5, 10, 0, 0, Math.PI * 2);
      ctx.moveTo(-10, 0);
      ctx.lineTo(10, 0);
      ctx.stroke();
      break;
    }
    case 'web':
    case 'fileserver': {
      for (let i = 0; i < 3; i++) {
        rr(-9, -10 + i * 7, 18, 5.5, 1.5);
        ctx.stroke();
        ctx.fillRect(4, -8.4 + i * 7, 2, 2);
      }
      if (type === 'fileserver') {
        ctx.fillRect(-6, -8.2 + 0, 6, 1.6);
      }
      break;
    }
    case 'db': {
      ctx.beginPath();
      ctx.ellipse(0, -7, 9, 3.5, 0, 0, Math.PI * 2);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(-9, -7);
      ctx.lineTo(-9, 7);
      ctx.ellipse(0, 7, 9, 3.5, 0, Math.PI, 0, true);
      ctx.lineTo(9, -7);
      ctx.stroke();
      ctx.beginPath();
      ctx.ellipse(0, 0, 9, 3.5, 0, 0, Math.PI);
      ctx.stroke();
      break;
    }
    case 'attacker': {
      // hooded figure
      ctx.beginPath();
      ctx.moveTo(-10, 10);
      ctx.quadraticCurveTo(-11, -10, 0, -11);
      ctx.quadraticCurveTo(11, -10, 10, 10);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(-5, -1);
      ctx.lineTo(-1.5, 0.5);
      ctx.moveTo(5, -1);
      ctx.lineTo(1.5, 0.5);
      ctx.stroke();
      break;
    }
    case 'bot': {
      rr(-8, -5, 16, 12, 3);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(0, -5);
      ctx.lineTo(0, -10);
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(0, -10.5, 1.6, 0, Math.PI * 2);
      ctx.fill();
      ctx.fillRect(-4.5, -1, 2.6, 2.6);
      ctx.fillRect(2, -1, 2.6, 2.6);
      break;
    }
    case 'vpn': {
      ctx.beginPath();
      ctx.arc(0, -3, 5, Math.PI, 0);
      ctx.stroke();
      rr(-8, -3, 16, 12, 2);
      ctx.stroke();
      ctx.fillRect(-1, 1, 2, 4);
      break;
    }
    case 'scrubber': {
      ctx.beginPath();
      ctx.moveTo(-11, -8);
      ctx.lineTo(11, -8);
      ctx.lineTo(2, 2);
      ctx.lineTo(2, 9);
      ctx.lineTo(-2, 9);
      ctx.lineTo(-2, 2);
      ctx.closePath();
      ctx.stroke();
      break;
    }
    case 'c2': {
      ctx.beginPath();
      ctx.moveTo(-6, 10);
      ctx.lineTo(0, -4);
      ctx.lineTo(6, 10);
      ctx.moveTo(-3.5, 4);
      ctx.lineTo(3.5, 4);
      ctx.stroke();
      for (const r of [5, 9]) {
        ctx.beginPath();
        ctx.arc(0, -5, r, Math.PI * 1.15, Math.PI * 1.85);
        ctx.stroke();
      }
      break;
    }
  }
  ctx.restore();
}

/* ---------------------------------------------------------------------- */
/* Drawing                                                                 */
/* ---------------------------------------------------------------------- */

function drawLink(
  ctx: CanvasRenderingContext2D,
  a: [number, number],
  b: [number, number],
  link: NetworkLink,
  time: number,
  dim: boolean,
): void {
  const style = link.style ?? 'normal';
  ctx.save();
  if (style === 'hijack') {
    ctx.strokeStyle = 'rgba(239,68,68,0.85)';
    ctx.lineWidth = 2.5;
    ctx.setLineDash([8, 6]);
    ctx.lineDashOffset = -time * 30;
  } else if (style === 'tunnel') {
    ctx.strokeStyle = 'rgba(34,211,238,0.35)';
    ctx.lineWidth = 9;
  } else if (style === 'blocked') {
    ctx.strokeStyle = 'rgba(245,158,11,0.75)';
    ctx.lineWidth = 2;
    ctx.setLineDash([3, 5]);
  } else {
    ctx.strokeStyle = dim ? 'rgba(71,85,105,0.35)' : 'rgba(100,116,139,0.55)';
    ctx.lineWidth = 2;
    if (dim) ctx.setLineDash([4, 6]);
  }
  ctx.beginPath();
  if (style === 'hijack') {
    // curved detour
    const mx = (a[0] + b[0]) / 2;
    const my = (a[1] + b[1]) / 2;
    const dx = b[0] - a[0];
    const dy = b[1] - a[1];
    const len = Math.hypot(dx, dy) || 1;
    const cx = mx - (dy / len) * 30;
    const cy = my + (dx / len) * 30;
    ctx.moveTo(a[0], a[1]);
    ctx.quadraticCurveTo(cx, cy, b[0], b[1]);
  } else {
    ctx.moveTo(a[0], a[1]);
    ctx.lineTo(b[0], b[1]);
  }
  ctx.stroke();
  if (link.label && style !== 'normal') {
    const mx = (a[0] + b[0]) / 2;
    const my = (a[1] + b[1]) / 2 + (style === 'hijack' ? 14 : -10);
    ctx.setLineDash([]);
    ctx.font = '600 10px ui-sans-serif, system-ui, sans-serif';
    const tw = ctx.measureText(link.label).width;
    ctx.fillStyle = 'rgba(2,6,23,0.85)';
    ctx.fillRect(mx - tw / 2 - 5, my - 8, tw + 10, 15);
    ctx.fillStyle = style === 'hijack' ? '#fca5a5' : style === 'tunnel' ? '#67e8f9' : '#fcd34d';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(link.label, mx, my);
  }
  ctx.restore();
}

function packetXY(p: LivePacket, w: number, h: number): [number, number] | null {
  const a = engine.nodes.get(p.path[Math.min(p.seg, p.path.length - 1)]);
  const b = engine.nodes.get(p.path[Math.min(p.seg + 1, p.path.length - 1)]);
  if (!a || !b) return null;
  const [ax, ay] = nodePos(a, w, h);
  const [bx, by] = nodePos(b, w, h);
  if (p.state === 'dropped') {
    const n = engine.nodes.get(p.dropNode ?? p.path[p.seg]);
    if (!n) return null;
    const [nx, ny] = nodePos(n, w, h);
    return [nx, ny - NODE_R - 6];
  }
  return [ax + (bx - ax) * p.t, ay + (by - ay) * p.t];
}

function draw(ctx: CanvasRenderingContext2D, w: number, h: number, hover: Hover, selectedNode: string | null, now: number): void {
  const t = now / 1000;
  ctx.clearRect(0, 0, w, h);

  // Background grid
  const g = ctx.createRadialGradient(w / 2, h / 2, 50, w / 2, h / 2, Math.max(w, h));
  g.addColorStop(0, '#0b1324');
  g.addColorStop(1, '#020617');
  ctx.fillStyle = g;
  ctx.fillRect(0, 0, w, h);
  ctx.fillStyle = 'rgba(148,163,184,0.07)';
  for (let x = 16; x < w; x += 32) for (let y = 16; y < h; y += 32) ctx.fillRect(x, y, 1.5, 1.5);

  const mission = engine.mission;
  if (!mission) return;

  // Links
  for (const l of mission.topology.links) {
    const a = engine.nodes.get(l.from);
    const b = engine.nodes.get(l.to);
    if (!a || !b) continue;
    const sa = engine.nodeStatus(a.id);
    const sb = engine.nodeStatus(b.id);
    const dim = sa === 'offline' || sb === 'offline' || sa === 'isolated' || sb === 'isolated';
    drawLink(ctx, nodePos(a, w, h), nodePos(b, w, h), l, t, dim);
  }
  for (const l of engine.extraLinks()) {
    const a = engine.nodes.get(l.from);
    const b = engine.nodes.get(l.to);
    if (!a || !b) continue;
    drawLink(ctx, nodePos(a, w, h), nodePos(b, w, h), l, t, false);
  }

  // Nodes
  const gauges = engine.gauges();
  for (const n of mission.topology.nodes) {
    const [x, y] = nodePos(n, w, h);
    const status = engine.nodeStatus(n.id);
    const color = STATUS_COLORS[status];
    const isHover = hover?.type === 'node' && hover.id === n.id;

    // glow
    const pulse = status === 'attacked' || status === 'infected' ? 0.5 + 0.5 * Math.sin(t * 5) : 0.6;
    const glow = ctx.createRadialGradient(x, y, NODE_R * 0.6, x, y, NODE_R * 2.1);
    glow.addColorStop(0, color + Math.round(70 * pulse).toString(16).padStart(2, '0'));
    glow.addColorStop(1, color + '00');
    ctx.fillStyle = glow;
    ctx.beginPath();
    ctx.arc(x, y, NODE_R * 2.1, 0, Math.PI * 2);
    ctx.fill();

    ctx.beginPath();
    ctx.arc(x, y, NODE_R, 0, Math.PI * 2);
    ctx.fillStyle = '#0b1220';
    ctx.fill();
    ctx.lineWidth = isHover ? 4 : 3;
    ctx.strokeStyle = color;
    if (status === 'isolated' || status === 'offline') ctx.setLineDash([5, 4]);
    ctx.stroke();
    ctx.setLineDash([]);

    if (selectedNode === n.id) {
      ctx.beginPath();
      ctx.arc(x, y, NODE_R + 7, 0, Math.PI * 2);
      ctx.strokeStyle = 'rgba(255,255,255,0.8)';
      ctx.lineWidth = 1.5;
      ctx.setLineDash([3, 3]);
      ctx.lineDashOffset = -t * 10;
      ctx.stroke();
      ctx.setLineDash([]);
    }

    const iconColor = n.type === 'attacker' || n.type === 'bot' || n.type === 'c2' ? (status === 'neutral' ? '#94a3b8' : '#fca5a5') : '#e2e8f0';
    drawIcon(ctx, n.type, x, y, iconColor);

    // labels
    ctx.textAlign = 'center';
    ctx.textBaseline = 'top';
    ctx.font = '600 12px ui-sans-serif, system-ui, sans-serif';
    ctx.fillStyle = '#e2e8f0';
    ctx.fillText(n.label, x, y + NODE_R + 6);
    ctx.font = '10px ui-monospace, SFMono-Regular, Menlo, monospace';
    ctx.fillStyle = '#94a3b8';
    ctx.fillText(n.ip, x, y + NODE_R + 21);

    const gauge = gauges.find((gg) => gg.nodeId === n.id);
    if (gauge) {
      const gw = 92;
      const gx = x - gw / 2;
      const gy = y + NODE_R + 36;
      ctx.fillStyle = 'rgba(15,23,42,0.95)';
      ctx.fillRect(gx - 1, gy - 1, gw + 2, 9);
      const v = Math.max(0, Math.min(1, gauge.value));
      ctx.fillStyle = v > 0.85 ? '#ef4444' : v > 0.6 ? '#f59e0b' : '#eab308';
      if (v < 0.4) ctx.fillStyle = '#10b981';
      ctx.fillRect(gx, gy, gw * v, 7);
      ctx.strokeStyle = 'rgba(148,163,184,0.5)';
      ctx.lineWidth = 1;
      ctx.strokeRect(gx - 1, gy - 1, gw + 2, 9);
      ctx.font = '600 9px ui-sans-serif, system-ui, sans-serif';
      ctx.fillStyle = '#cbd5e1';
      ctx.fillText(`${gauge.label} ${Math.round(v * 100)}%`, x, gy + 10);
    }
  }

  // Packets
  for (const p of engine.packets) {
    const pos = packetXY(p, w, h);
    if (!pos) continue;
    const [px, py] = pos;
    p.px = px;
    p.py = py;
    const color = PACKET_COLORS[p.kind];
    if (p.state === 'dropped') {
      const a = Math.max(0, p.fade / 0.9);
      ctx.save();
      ctx.globalAlpha = a;
      ctx.strokeStyle = p.legit ? '#f59e0b' : '#f87171';
      ctx.lineWidth = 2.5;
      const s = 6;
      ctx.beginPath();
      ctx.moveTo(px - s, py - s);
      ctx.lineTo(px + s, py + s);
      ctx.moveTo(px + s, py - s);
      ctx.lineTo(px - s, py + s);
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(px, py, 8 + (1 - a) * 14, 0, Math.PI * 2);
      ctx.lineWidth = 1.5;
      ctx.stroke();
      ctx.restore();
      continue;
    }
    const isSel = engine.selectedPacketId === p.id;
    const isHover = hover?.type === 'packet' && hover.id === p.id;
    ctx.beginPath();
    ctx.arc(px, py, isHover || isSel ? 11 : 9, 0, Math.PI * 2);
    ctx.fillStyle = color + '33';
    ctx.fill();
    ctx.beginPath();
    ctx.arc(px, py, p.kind === 'malicious' ? 5.5 : 4.5, 0, Math.PI * 2);
    ctx.fillStyle = color;
    ctx.fill();
    if (isSel || isHover) {
      ctx.beginPath();
      ctx.arc(px, py, 10, 0, Math.PI * 2);
      ctx.strokeStyle = '#ffffff';
      ctx.lineWidth = 1.5;
      ctx.stroke();
    }
  }

  // Overlay status text
  if (engine.frozen || engine.speed === 0) {
    const text = engine.frozen ? 'SIMULATION FROZEN — INSPECTING PACKET' : 'PAUSED';
    ctx.font = '700 11px ui-sans-serif, system-ui, sans-serif';
    const tw = ctx.measureText(text).width;
    ctx.fillStyle = 'rgba(8,47,73,0.9)';
    ctx.beginPath();
    ctx.roundRect(w / 2 - tw / 2 - 12, 10, tw + 24, 24, 12);
    ctx.fill();
    ctx.fillStyle = '#67e8f9';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(text, w / 2, 22);
  } else if (engine.speed !== 1) {
    ctx.font = '700 11px ui-sans-serif, system-ui, sans-serif';
    ctx.fillStyle = '#fcd34d';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(engine.speed < 1 ? `SLOW-MO ${engine.speed}x` : `FAST ${engine.speed}x`, w / 2, 22);
  }

  // Hover tooltip
  if (hover?.type === 'node') {
    const n = engine.nodes.get(hover.id);
    if (n) {
      const [x, y] = nodePos(n, w, h);
      const text = 'Click to inspect';
      ctx.font = '600 10px ui-sans-serif, system-ui, sans-serif';
      const tw = ctx.measureText(text).width;
      ctx.fillStyle = 'rgba(15,23,42,0.95)';
      ctx.beginPath();
      ctx.roundRect(x - tw / 2 - 8, y - NODE_R - 26, tw + 16, 18, 6);
      ctx.fill();
      ctx.fillStyle = '#e2e8f0';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(text, x, y - NODE_R - 17);
    }
  }
}

/* ---------------------------------------------------------------------- */
/* Component                                                               */
/* ---------------------------------------------------------------------- */

export function NetworkCanvas() {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const wrapRef = useRef<HTMLDivElement>(null);
  const size = useRef({ w: 800, h: 500 });
  const hover = useRef<Hover>(null);
  const inspectPacket = useGame((s) => s.inspectPacket);
  const inspectNode = useGame((s) => s.inspectNode);
  const inspector = useGame((s) => s.inspector);
  const selectedNode = useRef<string | null>(null);
  selectedNode.current = inspector?.type === 'node' ? inspector.nodeId : null;

  useEffect(() => {
    const canvas = canvasRef.current;
    const wrap = wrapRef.current;
    if (!canvas || !wrap) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const resize = () => {
      const r = wrap.getBoundingClientRect();
      const dpr = window.devicePixelRatio || 1;
      size.current = { w: r.width, h: r.height };
      canvas.width = Math.max(1, Math.floor(r.width * dpr));
      canvas.height = Math.max(1, Math.floor(r.height * dpr));
      canvas.style.width = r.width + 'px';
      canvas.style.height = r.height + 'px';
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(wrap);

    let raf = 0;
    let last = performance.now();
    const loop = (now: number) => {
      const dt = (now - last) / 1000;
      last = now;
      engine.step(dt);
      draw(ctx, size.current.w, size.current.h, hover.current, selectedNode.current, now);
      raf = requestAnimationFrame(loop);
    };
    raf = requestAnimationFrame(loop);
    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
    };
  }, []);

  const hitTest = (clientX: number, clientY: number): Hover => {
    const canvas = canvasRef.current;
    if (!canvas || !engine.mission) return null;
    const r = canvas.getBoundingClientRect();
    const x = clientX - r.left;
    const y = clientY - r.top;
    let best: LivePacket | null = null;
    let bestD = 13;
    for (const p of engine.packets) {
      if (p.state !== 'moving') continue;
      const d = Math.hypot(p.px - x, p.py - y);
      if (d < bestD) {
        bestD = d;
        best = p;
      }
    }
    if (best) return { type: 'packet', id: best.id };
    const { w, h } = size.current;
    for (const n of engine.mission.topology.nodes) {
      const [nx, ny] = nodePos(n, w, h);
      if (Math.hypot(nx - x, ny - y) <= NODE_R + 6) return { type: 'node', id: n.id };
    }
    return null;
  };

  const onMove = (e: React.MouseEvent) => {
    hover.current = hitTest(e.clientX, e.clientY);
    if (canvasRef.current) canvasRef.current.style.cursor = hover.current ? 'pointer' : 'default';
  };

  const onClick = (e: React.MouseEvent) => {
    const hit = hitTest(e.clientX, e.clientY);
    if (!hit) return;
    if (hit.type === 'packet') {
      const snap = engine.selectPacket(hit.id);
      if (snap) inspectPacket(snap, true);
    } else {
      inspectNode(hit.id);
    }
  };

  return (
    <div ref={wrapRef} className="absolute inset-0" data-tour="canvas">
      <canvas
        ref={canvasRef}
        onMouseMove={onMove}
        onMouseLeave={() => (hover.current = null)}
        onClick={onClick}
        className="block"
        aria-label="Interactive network map. Click packets or nodes to inspect them."
      />
    </div>
  );
}
