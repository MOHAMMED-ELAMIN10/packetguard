import { ArrowRight, Ban, Lightbulb, ShieldAlert, Sparkles, X } from 'lucide-react';
import { useGame } from '../store/gameStore';
import { KIND_BG, PACKET_LABELS } from './theme';

function Row({ k, v, mono = true }: { k: string; v: string | number | undefined; mono?: boolean }) {
  return (
    <div className="grid grid-cols-[110px_1fr] gap-2 border-b border-slate-800/80 py-1.5 text-xs">
      <span className="text-slate-400">{k}</span>
      <span className={`${mono ? 'font-mono' : ''} break-all text-slate-100`}>{v === undefined || v === '' ? '—' : v}</span>
    </div>
  );
}

export function PacketInspector() {
  const inspector = useGame((s) => s.inspector);
  const close = useGame((s) => s.closeInspector);
  const simple = useGame((s) => s.explainSimply);
  const toggleSimple = useGame((s) => s.toggleExplainSimply);
  if (!inspector || inspector.type !== 'packet') return null;
  const p = inspector.packet;
  const f = p.fields;
  const ports = f.srcPort !== undefined || f.dstPort !== undefined ? `${f.srcPort ?? '—'} → ${f.dstPort ?? '—'}` : 'n/a (no TCP/UDP header)';

  return (
    <aside
      data-tour="inspector"
      className="animate-slide-in z-20 flex h-full w-[340px] shrink-0 flex-col overflow-hidden border-l border-slate-700 bg-slate-900 xl:w-[360px]"
    >
      <header className="flex items-center justify-between border-b border-slate-700 px-4 py-3">
        <div>
          <p className="text-[10px] font-semibold uppercase tracking-widest text-cyan-400">Live Packet Inspector</p>
          <div className="mt-1 flex items-center gap-2">
            <span className={`rounded px-2 py-0.5 text-xs font-semibold ring-1 ${KIND_BG[p.kind]}`}>{PACKET_LABELS[p.kind]}</span>
            <span className="text-sm font-semibold text-slate-100">{f.protocol}</span>
            {p.isReply && <span className="text-[10px] uppercase text-slate-400">reply</span>}
          </div>
        </div>
        <button onClick={close} className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white" aria-label="Close inspector">
          <X size={18} />
        </button>
      </header>

      <div className="flex-1 space-y-3 overflow-y-auto px-4 py-3">
        {p.dropReason && (
          <div className="flex gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-2 text-xs text-amber-200">
            <Ban size={14} className="mt-0.5 shrink-0" />
            <span>
              <b>Dropped:</b> {p.dropReason}
            </span>
          </div>
        )}

        <div className="flex items-center gap-1.5 rounded-lg bg-slate-800/60 px-2 py-1.5 text-[11px] text-slate-300">
          <span className="font-semibold text-slate-400">Path:</span>
          <div className="flex flex-wrap items-center gap-1">
            {p.pathLabels.map((l, i) => (
              <span key={i} className="flex items-center gap-1">
                {i > 0 && <ArrowRight size={10} className="text-slate-500" />}
                <span>{l}</span>
              </span>
            ))}
          </div>
        </div>

        <div className={`rounded-lg px-2 py-1 text-[11px] font-semibold ${p.legit ? 'bg-emerald-500/10 text-emerald-300' : 'bg-red-500/10 text-red-300'}`}>
          {p.legit ? 'Legitimate traffic: blocking this hurts real users' : 'Attack-related traffic'}
        </div>

        <section>
          <h4 className="mb-1 text-[10px] font-bold uppercase tracking-wider text-slate-400">Headers</h4>
          <Row k="Source IP" v={f.srcIp} />
          <Row k="Destination IP" v={f.dstIp} />
          <Row k="Source MAC" v={f.srcMac} />
          <Row k="Dest MAC" v={f.dstMac} />
          <Row k="Protocol" v={`${f.protocol} (${f.transport === 'L2' ? 'Layer 2' : f.transport})`} />
          <Row k="Ports" v={ports} />
          <Row k="Flags" v={f.flags} />
          <Row k="Size / TTL" v={`${f.size} bytes / TTL ${f.ttl}`} />
          <Row k="Info" v={f.info} mono={false} />
        </section>

        <section>
          <h4 className="mb-1 text-[10px] font-bold uppercase tracking-wider text-slate-400">
            Payload {p.kind === 'encrypted' && <span className="ml-1 normal-case text-cyan-400">(ciphertext: unreadable)</span>}
          </h4>
          <pre
            className={`max-h-36 overflow-auto whitespace-pre-wrap break-all rounded-lg border p-2 font-mono text-[11px] leading-relaxed ${
              p.kind === 'encrypted' ? 'border-cyan-800 bg-cyan-950/40 text-cyan-200' : p.danger ? 'border-red-900 bg-red-950/30 text-red-100' : 'border-slate-700 bg-slate-950 text-slate-200'
            }`}
          >
            {f.payload}
          </pre>
        </section>

        <section className="rounded-lg border border-violet-500/30 bg-violet-500/10 p-3">
          <div className="mb-1.5 flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-xs font-semibold text-violet-200">
              <Lightbulb size={14} /> ARIA explains
            </span>
            <button
              onClick={toggleSimple}
              className={`flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-semibold ring-1 ${simple ? 'bg-violet-500 text-white ring-violet-400' : 'text-violet-200 ring-violet-500/50 hover:bg-violet-500/20'}`}
            >
              <Sparkles size={10} /> Explain Simply
            </button>
          </div>
          <p className="text-xs leading-relaxed text-slate-200">{simple ? p.simple : p.explain}</p>
          {p.danger && (
            <p className="mt-2 flex gap-1.5 rounded-md bg-red-500/10 p-2 text-xs text-red-200">
              <ShieldAlert size={14} className="mt-0.5 shrink-0" />
              <span>{p.danger}</span>
            </p>
          )}
        </section>
      </div>
      {inspector.live && (
        <footer className="border-t border-slate-700 px-4 py-2 text-center text-[11px] text-slate-400">
          Simulation is frozen while you inspect. Close to resume.
        </footer>
      )}
    </aside>
  );
}
