import { BookOpenCheck, ChevronRight, RotateCcw, ShieldCheck, Siren } from 'lucide-react';
import { engine, useEngineVersion } from '../engine/engineInstance';
import { useGame } from '../store/gameStore';

/** Success / failure banners shown over the map during Phase 3 and Endless Wave. */
export function OutcomeOverlay() {
  useEngineVersion();
  const phase = useGame((s) => s.phase);
  const endless = useGame((s) => s.endless);
  const wave = useGame((s) => s.wave);
  const startDefense = useGame((s) => s.startDefense);
  const startWalkthrough = useGame((s) => s.startWalkthrough);
  const goDebrief = useGame((s) => s.goDebrief);
  const setEndless = useGame((s) => s.setEndless);

  if (phase === 'defense' && engine.outcome === 'success' && engine.result) {
    const result = engine.result;
    return (
      <div className="absolute inset-0 z-30 flex items-center justify-center bg-slate-950/50">
        <div className="animate-pop rounded-2xl border border-emerald-500/50 bg-slate-900/95 px-8 py-6 text-center shadow-2xl shadow-emerald-950">
          <ShieldCheck size={44} className="mx-auto text-emerald-400" />
          <h3 className="mt-2 text-2xl font-bold text-white">Network secured!</h3>
          <p className="mt-1 text-sm text-slate-300">Every objective is complete and the attack is contained.</p>
          <button onClick={() => goDebrief(result)} autoFocus className="mt-4 inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-5 py-2 text-sm font-bold text-slate-950 hover:bg-emerald-400">
            Continue to debrief <ChevronRight size={16} />
          </button>
        </div>
      </div>
    );
  }

  if (phase === 'defense' && engine.outcome === 'failed') {
    const last = engine.messages[engine.messages.length - 1];
    return (
      <div className="absolute inset-0 z-30 flex items-center justify-center bg-slate-950/60">
        <div className="animate-pop max-w-md rounded-2xl border border-red-500/50 bg-slate-900/95 px-8 py-6 text-center shadow-2xl shadow-red-950">
          <Siren size={44} className="mx-auto text-red-400" />
          <h3 className="mt-2 text-2xl font-bold text-white">Network breached</h3>
          <p className="mt-2 text-sm leading-relaxed text-slate-300">{last?.text}</p>
          <p className="mt-2 text-xs text-slate-400">No penalty for retrying. Every SOC analyst learns by doing. Use the Hint buttons next to each objective.</p>
          <div className="mt-4 flex justify-center gap-2">
            <button onClick={startWalkthrough} className="inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-sm text-slate-300 ring-1 ring-slate-600 hover:bg-slate-800">
              <BookOpenCheck size={15} /> Rewatch walkthrough
            </button>
            <button onClick={startDefense} autoFocus className="inline-flex items-center gap-1.5 rounded-lg bg-red-500 px-4 py-2 text-sm font-bold text-white hover:bg-red-400">
              <RotateCcw size={15} /> Retry defense
            </button>
          </div>
        </div>
      </div>
    );
  }

  if (phase === 'sandbox' && endless && engine.outcome === 'failed') {
    return (
      <div className="absolute inset-0 z-30 flex items-center justify-center bg-slate-950/60">
        <div className="animate-pop rounded-2xl border border-fuchsia-500/50 bg-slate-900/95 px-8 py-6 text-center shadow-2xl">
          <Siren size={40} className="mx-auto text-fuchsia-300" />
          <h3 className="mt-2 text-2xl font-bold text-white">Endless run over</h3>
          <p className="mt-1 text-sm text-slate-300">
            You survived <b className="text-fuchsia-200">{Math.max(0, wave - 1)}</b> full wave{wave - 1 === 1 ? '' : 's'}.
          </p>
          <button onClick={() => setEndless(true)} className="mt-4 inline-flex items-center gap-1.5 rounded-lg bg-fuchsia-500 px-5 py-2 text-sm font-bold text-white hover:bg-fuchsia-400">
            <RotateCcw size={15} /> Try again
          </button>
        </div>
      </div>
    );
  }
  return null;
}
