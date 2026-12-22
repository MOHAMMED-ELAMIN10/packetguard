import { useEffect, useMemo, useRef, useState } from 'react';
import { BookOpen, Lock, NotebookText, Search, X } from 'lucide-react';
import { GLOSSARY } from '../data/glossary';
import { getMission } from '../data/missions';
import { useGame } from '../store/gameStore';
import { RedBlueCard } from './QuizModal';

export function GlossaryDrawer() {
  const open = useGame((s) => s.glossaryOpen);
  const tab = useGame((s) => s.glossaryTab);
  const focus = useGame((s) => s.glossaryFocus);
  const close = useGame((s) => s.closeGlossary);
  const openGlossary = useGame((s) => s.openGlossary);
  const unlocked = useGame((s) => s.unlockedTerms);
  const manual = useGame((s) => s.fieldManual);
  const simple = useGame((s) => s.explainSimply);
  const [query, setQuery] = useState('');
  const listRef = useRef<HTMLDivElement>(null);

  const unlockedSet = useMemo(() => new Set(unlocked), [unlocked]);
  const terms = useMemo(() => {
    const q = query.trim().toLowerCase();
    return GLOSSARY.filter((t) => !q || t.term.toLowerCase().includes(q) || t.definition.toLowerCase().includes(q) || t.simple.toLowerCase().includes(q)).sort((a, b) => {
      const ua = unlockedSet.has(a.id) ? 0 : 1;
      const ub = unlockedSet.has(b.id) ? 0 : 1;
      return ua - ub || a.term.localeCompare(b.term);
    });
  }, [query, unlockedSet]);

  useEffect(() => {
    if (!open || !focus) return;
    const t = window.setTimeout(() => {
      listRef.current?.querySelector(`[data-term="${focus}"]`)?.scrollIntoView({ block: 'center', behavior: 'smooth' });
    }, 60);
    return () => window.clearTimeout(t);
  }, [open, focus, tab]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && close();
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, close]);

  if (!open) return null;
  const unlockedCount = GLOSSARY.filter((t) => unlockedSet.has(t.id)).length;

  return (
    <div className="fixed inset-0 z-[60] flex justify-end bg-slate-950/50" onClick={close}>
      <aside onClick={(e) => e.stopPropagation()} className="animate-slide-in flex h-full w-[460px] max-w-full flex-col border-l border-slate-700 bg-slate-900 shadow-2xl">
        <header className="flex items-center justify-between border-b border-slate-700 px-4 py-3">
          <div className="flex gap-1">
            <button
              onClick={() => openGlossary('glossary')}
              className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-semibold ${tab === 'glossary' ? 'bg-cyan-500/20 text-cyan-200' : 'text-slate-400 hover:text-white'}`}
            >
              <BookOpen size={15} /> Glossary
            </button>
            <button
              onClick={() => openGlossary('manual')}
              className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-semibold ${tab === 'manual' ? 'bg-cyan-500/20 text-cyan-200' : 'text-slate-400 hover:text-white'}`}
            >
              <NotebookText size={15} /> Field Manual
            </button>
          </div>
          <button onClick={close} className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white" aria-label="Close glossary">
            <X size={18} />
          </button>
        </header>

        {tab === 'glossary' ? (
          <>
            <div className="border-b border-slate-800 p-3">
              <div className="flex items-center gap-2 rounded-lg border border-slate-600 bg-slate-950 px-3 py-2 focus-within:border-cyan-500">
                <Search size={15} className="text-slate-500" />
                <input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Search terms (e.g. ARP, SYN, DNSSEC)…"
                  className="flex-1 bg-transparent text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none"
                  autoFocus
                />
              </div>
              <p className="mt-2 text-[11px] text-slate-500">
                {unlockedCount} / {GLOSSARY.length} terms unlocked. Open missions to unlock more.
              </p>
            </div>
            <div ref={listRef} className="flex-1 space-y-2 overflow-y-auto p-3">
              {terms.map((t) => {
                const isUnlocked = unlockedSet.has(t.id);
                return (
                  <article
                    key={t.id}
                    data-term={t.id}
                    className={`rounded-lg border p-3 ${focus === t.id ? 'border-cyan-400 bg-cyan-500/10' : 'border-slate-700 bg-slate-800/40'}`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <h4 className={`text-sm font-semibold ${isUnlocked ? 'text-white' : 'text-slate-500'}`}>{t.term}</h4>
                      <div className="flex gap-1">
                        {t.missions.slice(0, 4).map((mid) => (
                          <span key={mid} className="rounded bg-slate-700/70 px-1.5 text-[10px] text-slate-300">
                            M{mid}
                          </span>
                        ))}
                      </div>
                    </div>
                    {isUnlocked ? (
                      <>
                        <p className="mt-1 text-[13px] leading-relaxed text-slate-300">{simple ? t.simple : t.definition}</p>
                        {!simple && <p className="mt-1 text-xs italic text-violet-300">Simply: {t.simple}</p>}
                      </>
                    ) : (
                      <p className="mt-1 flex items-center gap-1.5 text-xs text-slate-500">
                        <Lock size={12} /> Unlocks in Mission {Math.min(...t.missions)}
                      </p>
                    )}
                  </article>
                );
              })}
              {terms.length === 0 && <p className="p-4 text-center text-sm text-slate-500">No terms match "{query}".</p>}
            </div>
          </>
        ) : (
          <div className="flex-1 space-y-3 overflow-y-auto p-3">
            {manual.length === 0 && (
              <p className="rounded-lg border border-dashed border-slate-700 p-6 text-center text-sm text-slate-400">
                Complete a mission to save its Red Team vs. Blue Team summary card here.
              </p>
            )}
            {[...manual]
              .sort((a, b) => a - b)
              .map((id) => {
                const m = getMission(id);
                return <RedBlueCard key={id} summary={m.summary} title={`M${m.id} · ${m.title}`} />;
              })}
          </div>
        )}
      </aside>
    </div>
  );
}
