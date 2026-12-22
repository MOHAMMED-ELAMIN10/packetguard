import { useState } from 'react';
import { Filter } from 'lucide-react';
import { engine, useEngineVersion } from '../engine/engineInstance';
import { useGame } from '../store/gameStore';
import { KIND_TEXT, PACKET_COLORS } from './theme';

export function TrafficFeed() {
  useEngineVersion();
  const [anomaliesOnly, setAnomaliesOnly] = useState(false);
  const inspectPacket = useGame((s) => s.inspectPacket);
  const rows = engine.logs
    .filter((l) => !anomaliesOnly || l.kind === 'malicious' || l.kind === 'suspicious' || l.dropped)
    .slice(-120)
    .reverse();

  return (
    <div className="flex h-full min-h-0 flex-col" data-tour="feed">
      <div className="flex items-center justify-between border-b border-slate-800 px-3 py-2">
        <span className="text-[11px] text-slate-400">
          Mini-Wireshark · {engine.logs.length} packets captured · click a row to inspect
        </span>
        <button
          onClick={() => setAnomaliesOnly((v) => !v)}
          className={`flex items-center gap-1 rounded-md px-2 py-1 text-[11px] font-semibold ring-1 ${
            anomaliesOnly ? 'bg-red-500/20 text-red-200 ring-red-500/50' : 'text-slate-300 ring-slate-600 hover:bg-slate-800'
          }`}
        >
          <Filter size={11} /> Anomalies
        </button>
      </div>
      <div className="grid grid-cols-[44px_1fr_64px] gap-2 border-b border-slate-800 bg-slate-900 px-3 py-1 text-[10px] font-bold uppercase tracking-wider text-slate-500">
        <span>Time</span>
        <span>Src → Dst · Info</span>
        <span>Proto</span>
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto font-mono text-[11px]">
        {rows.length === 0 && <p className="p-3 font-sans text-xs text-slate-500">Waiting for traffic…</p>}
        {rows.map((l) => (
          <button
            key={l.id}
            onClick={() => l.snapshot && inspectPacket(l.snapshot, false)}
            className={`grid w-full grid-cols-[44px_1fr_64px] gap-2 border-b border-slate-800/60 px-3 py-1 text-left hover:bg-slate-800/70 ${
              l.kind === 'malicious' ? 'bg-red-500/[0.07]' : l.kind === 'suspicious' ? 'bg-amber-500/[0.06]' : ''
            }`}
            style={{ borderLeft: `3px solid ${PACKET_COLORS[l.kind]}` }}
          >
            <span className="text-slate-500">{l.time.toFixed(1)}</span>
            <span className="min-w-0">
              <span className="block truncate text-slate-300">
                {l.src} → {l.dst}
              </span>
              <span className={`block truncate ${l.dropped ? 'text-slate-400 line-through decoration-slate-600' : KIND_TEXT[l.kind]}`}>
                {l.dropped && <span className="mr-1 rounded bg-slate-700 px-1 text-[9px] font-bold text-slate-200 no-underline">DROP</span>}
                {l.info}
              </span>
            </span>
            <span className="truncate text-slate-400">{l.proto}</span>
          </button>
        ))}
      </div>
    </div>
  );
}
