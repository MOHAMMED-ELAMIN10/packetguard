import { X } from 'lucide-react';
import { engine, useEngineVersion } from '../engine/engineInstance';
import { useGame } from '../store/gameStore';
import { STATUS_COLORS, STATUS_LABELS } from './theme';

const FLAG_CLASS = {
  good: 'text-emerald-300',
  bad: 'text-red-300 font-semibold',
  warn: 'text-amber-300',
} as const;

export function NodeInspector() {
  useEngineVersion();
  const inspector = useGame((s) => s.inspector);
  const close = useGame((s) => s.closeInspector);
  if (!inspector || inspector.type !== 'node') return null;
  const node = engine.nodes.get(inspector.nodeId);
  if (!node) return null;
  const status = engine.nodeStatus(node.id);
  const sections = engine.nodeDetails(node.id);

  return (
    <aside
      data-tour="inspector"
      className="animate-slide-in z-20 flex h-full w-[340px] shrink-0 flex-col overflow-hidden border-l border-slate-700 bg-slate-900 xl:w-[360px]"
    >
      <header className="flex items-start justify-between border-b border-slate-700 px-4 py-3">
        <div>
          <p className="text-[10px] font-semibold uppercase tracking-widest text-cyan-400">Node Inspector</p>
          <h3 className="mt-0.5 text-base font-semibold text-white">{node.label}</h3>
          <div className="mt-1 flex items-center gap-1.5 text-xs">
            <span className="h-2 w-2 rounded-full" style={{ background: STATUS_COLORS[status] }} />
            <span style={{ color: STATUS_COLORS[status] }}>{STATUS_LABELS[status]}</span>
          </div>
        </div>
        <button onClick={close} className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white" aria-label="Close inspector">
          <X size={18} />
        </button>
      </header>
      <div className="flex-1 space-y-4 overflow-y-auto px-4 py-3">
        <section>
          <h4 className="mb-1 text-[10px] font-bold uppercase tracking-wider text-slate-400">Configuration</h4>
          {[
            ['Role', node.role],
            ['IP address', node.ip],
            ['MAC address', node.mac],
            ['Zone', node.zone],
            ['Open ports', node.openPorts?.join(', ') ?? '—'],
            ['Firewall rules', node.firewall ? `${engine.rules.length} loaded (rule builder applies here)` : '—'],
          ].map(([k, v]) => (
            <div key={k} className="grid grid-cols-[100px_1fr] gap-2 border-b border-slate-800/80 py-1.5 text-xs">
              <span className="text-slate-400">{k}</span>
              <span className="break-all font-mono text-slate-100">{v}</span>
            </div>
          ))}
        </section>
        {sections.map((s) => (
          <section key={s.title}>
            <h4 className="mb-1 text-[10px] font-bold uppercase tracking-wider text-cyan-300">{s.title}</h4>
            <div className="overflow-hidden rounded-lg border border-slate-700">
              {s.rows.map((r, i) => (
                <div key={i} className={`grid grid-cols-[1fr_1.2fr] gap-2 px-2 py-1.5 text-xs ${i % 2 ? 'bg-slate-800/40' : 'bg-slate-900/40'}`}>
                  <span className="break-all font-mono text-slate-300">{r.key}</span>
                  <span className={`break-words font-mono ${r.flag ? FLAG_CLASS[r.flag] : 'text-slate-100'}`}>{r.value}</span>
                </div>
              ))}
            </div>
            {s.note && <p className="mt-1.5 rounded-md bg-slate-800/60 p-2 text-[11px] leading-relaxed text-slate-300">{s.note}</p>}
          </section>
        ))}
        {sections.length === 0 && <p className="text-xs text-slate-400">No special tables on this device. Its status ring shows its health.</p>}
      </div>
    </aside>
  );
}
