import { BookOpen, Layers, Map as MapIcon, Play, Repeat, Sparkles, Swords, TriangleAlert } from 'lucide-react';
import { getMission } from '../data/missions';
import { getTerm } from '../data/glossary';
import { useGame } from '../store/gameStore';
import { MISSION_ICONS } from './theme';

export function BriefingModal() {
  const missionId = useGame((s) => s.missionId);
  const simple = useGame((s) => s.explainSimply);
  const toggleSimple = useGame((s) => s.toggleExplainSimply);
  const startWalkthrough = useGame((s) => s.startWalkthrough);
  const startDefense = useGame((s) => s.startDefense);
  const openMap = useGame((s) => s.openMap);
  const openGlossary = useGame((s) => s.openGlossary);
  const completed = useGame((s) => s.completed);
  const m = getMission(missionId);
  const Icon = MISSION_ICONS[m.icon];

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm">
      <div className="animate-pop max-h-[92vh] w-full max-w-3xl overflow-y-auto rounded-2xl border border-slate-700 bg-slate-900 shadow-2xl shadow-black">
        <header className="relative overflow-hidden border-b border-slate-700 px-6 py-5">
          <div className="pointer-events-none absolute -right-10 -top-10 h-40 w-40 rounded-full bg-cyan-500/10 blur-2xl" />
          <div className="flex items-start gap-4">
            <div className="flex h-14 w-14 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500/30 to-violet-500/30 ring-1 ring-cyan-400/40">
              <Icon size={28} className="text-cyan-200" />
            </div>
            <div className="min-w-0 flex-1">
              <p className="text-[11px] font-bold uppercase tracking-widest text-cyan-400">
                Phase 1 · Concept briefing · Mission {m.id} of 8
              </p>
              <h2 className="mt-0.5 text-2xl font-bold text-white">{m.title}</h2>
              <p className="text-sm text-slate-400">{m.subtitle}</p>
            </div>
            <div className="flex flex-col items-end gap-2">
              <span className="flex items-center gap-1.5 rounded-lg bg-violet-500/15 px-2.5 py-1 text-xs font-semibold text-violet-200 ring-1 ring-violet-500/40">
                <Layers size={13} /> OSI {m.osi.layers}
              </span>
              <button
                onClick={toggleSimple}
                className={`flex items-center gap-1 rounded-full px-2.5 py-1 text-[11px] font-semibold ring-1 ${simple ? 'bg-violet-500 text-white ring-violet-400' : 'text-violet-200 ring-violet-500/50 hover:bg-violet-500/20'}`}
              >
                <Sparkles size={11} /> Explain Simply
              </button>
            </div>
          </div>
          <p className="mt-3 text-xs text-slate-400">{m.osi.label}</p>
        </header>

        <div className="grid gap-3 px-6 py-5 md:grid-cols-2">
          <section className="rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-4 md:col-span-2">
            <h3 className="mb-1.5 text-xs font-bold uppercase tracking-wider text-emerald-300">1 · How normal traffic works</h3>
            <p className="text-sm leading-relaxed text-slate-200">{simple ? m.briefing.simpleNormal : m.briefing.normal}</p>
            <p className="mt-2 rounded-lg bg-slate-950/60 px-3 py-2 text-sm italic text-emerald-100">💡 Analogy: {m.briefing.analogy}</p>
          </section>
          <section className="rounded-xl border border-red-500/30 bg-red-500/5 p-4">
            <h3 className="mb-1.5 flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-red-300">
              <Swords size={13} /> 2 · What the attack exploits
            </h3>
            <p className="text-sm leading-relaxed text-slate-200">{simple ? m.briefing.simpleExploit : m.briefing.exploit}</p>
          </section>
          <section className="rounded-xl border border-amber-500/30 bg-amber-500/5 p-4">
            <h3 className="mb-1.5 flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-amber-300">
              <TriangleAlert size={13} /> 3 · Why it matters
            </h3>
            <p className="text-sm leading-relaxed text-slate-200">{m.briefing.stakes}</p>
          </section>
          <section className="md:col-span-2">
            <h3 className="mb-2 flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-slate-400">
              <BookOpen size={13} /> Glossary terms unlocked
            </h3>
            <div className="flex flex-wrap gap-1.5">
              {m.glossaryTerms.map((id) => {
                const t = getTerm(id);
                if (!t) return null;
                return (
                  <button
                    key={id}
                    onClick={() => openGlossary('glossary', id)}
                    className="rounded-full bg-slate-800 px-2.5 py-1 text-xs text-slate-200 ring-1 ring-slate-600 hover:bg-slate-700 hover:ring-cyan-500"
                  >
                    {t.term}
                  </button>
                );
              })}
            </div>
          </section>
        </div>

        <footer className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-700 px-6 py-4">
          <button onClick={openMap} className="flex items-center gap-1.5 rounded-lg px-3 py-2 text-sm text-slate-400 hover:bg-slate-800 hover:text-white">
            <MapIcon size={15} /> Campaign map
          </button>
          <div className="flex items-center gap-2">
            {completed.includes(m.id) && (
              <button onClick={startDefense} className="flex items-center gap-1.5 rounded-lg px-3 py-2 text-sm text-slate-300 ring-1 ring-slate-600 hover:bg-slate-800">
                <Repeat size={15} /> Replay defense only
              </button>
            )}
            <button
              onClick={startWalkthrough}
              autoFocus
              className="flex items-center gap-2 rounded-lg bg-cyan-500 px-5 py-2 text-sm font-bold text-slate-950 shadow-lg shadow-cyan-900/50 hover:bg-cyan-400"
            >
              <Play size={16} /> Start guided walkthrough
            </button>
          </div>
        </footer>
      </div>
    </div>
  );
}
