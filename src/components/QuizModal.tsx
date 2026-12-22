import { useState } from 'react';
import { Check, ChevronRight, Clock, HeartPulse, Map as MapIcon, RotateCcw, ShieldCheck, Star, Swords, Trophy, X } from 'lucide-react';
import { getMission, MISSIONS } from '../data/missions';
import { useGame } from '../store/gameStore';
import type { SummaryCard } from '../types/network';

export function Stars({ n, size = 18 }: { n: number; size?: number }) {
  return (
    <span className="flex items-center gap-0.5">
      {[1, 2, 3].map((i) => (
        <Star key={i} size={size} className={i <= n ? 'fill-amber-400 text-amber-400' : 'text-slate-600'} />
      ))}
    </span>
  );
}

export function RedBlueCard({ summary, title }: { summary: SummaryCard; title: string }) {
  return (
    <div className="overflow-hidden rounded-xl border border-slate-700">
      <div className="bg-slate-800/80 px-4 py-2 text-sm font-semibold text-white">{title}</div>
      <div className="grid md:grid-cols-2">
        <div className="border-b border-slate-700 bg-red-500/5 p-4 md:border-b-0 md:border-r">
          <h4 className="mb-2 flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-red-300">
            <Swords size={13} /> Red Team: how it works
          </h4>
          <ul className="space-y-1.5">
            {summary.redTeam.map((r) => (
              <li key={r} className="flex gap-2 text-[13px] leading-snug text-slate-200">
                <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-red-400" />
                {r}
              </li>
            ))}
          </ul>
        </div>
        <div className="bg-cyan-500/5 p-4">
          <h4 className="mb-2 flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-cyan-300">
            <ShieldCheck size={13} /> Blue Team: how to stop it
          </h4>
          <ul className="space-y-1.5">
            {summary.blueTeam.map((b) => (
              <li key={b} className="flex gap-2 text-[13px] leading-snug text-slate-200">
                <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-cyan-400" />
                {b}
              </li>
            ))}
          </ul>
        </div>
      </div>
      <p className="border-t border-slate-700 bg-slate-900 px-4 py-2.5 text-[13px] font-medium text-amber-200">🔑 {summary.takeaway}</p>
    </div>
  );
}

type Stage = 'results' | 'quiz' | 'summary';

export function QuizModal() {
  const missionId = useGame((s) => s.missionId);
  const result = useGame((s) => s.lastResult);
  const openMission = useGame((s) => s.openMission);
  const openMap = useGame((s) => s.openMap);
  const startDefense = useGame((s) => s.startDefense);
  const m = getMission(missionId);
  const [stage, setStage] = useState<Stage>('results');
  const [q, setQ] = useState(0);
  const [picked, setPicked] = useState<number | null>(null);
  const [correct, setCorrect] = useState(0);
  const question = m.quiz[q];
  const next = MISSIONS.find((x) => x.id === m.id + 1);

  const choose = (i: number) => {
    if (picked !== null) return;
    setPicked(i);
    if (i === question.correctIndex) setCorrect((c) => c + 1);
  };

  const advance = () => {
    if (q < m.quiz.length - 1) {
      setQ(q + 1);
      setPicked(null);
    } else {
      setStage('summary');
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/85 p-4 backdrop-blur-sm">
      <div className="animate-pop max-h-[92vh] w-full max-w-3xl overflow-y-auto rounded-2xl border border-slate-700 bg-slate-900 shadow-2xl shadow-black">
        <header className="border-b border-slate-700 px-6 py-4">
          <p className="text-[11px] font-bold uppercase tracking-widest text-cyan-400">Phase 4 · Debrief & mastery check</p>
          <h2 className="text-xl font-bold text-white">
            Mission {m.id}: {m.title}
          </h2>
        </header>

        {stage === 'results' && result && (
          <div className="px-6 py-6 text-center">
            <Trophy size={44} className="mx-auto text-amber-400" />
            <h3 className="mt-2 text-2xl font-bold text-white">Attack contained!</h3>
            <div className="mt-3 flex justify-center">
              <Stars n={result.stars} size={36} />
            </div>
            <ul className="mx-auto mt-5 max-w-md space-y-2 text-left">
              {[
                { ok: result.uptimeStar, icon: HeartPulse, text: `Uptime: lowest meter ${Math.round(Math.min(result.minHealth, result.minConf))}% (need ≥ 50%)` },
                { ok: result.speedStar, icon: Clock, text: `Speed: ${Math.round(result.elapsed)}s (par ${m.parTime}s)` },
                { ok: result.cleanStar, icon: ShieldCheck, text: `Precision: ${result.falsePositives} false-positive block${result.falsePositives === 1 ? '' : 's'} (need 0)` },
              ].map((c) => (
                <li key={c.text} className={`flex items-center gap-2 rounded-lg px-3 py-2 text-sm ${c.ok ? 'bg-emerald-500/10 text-emerald-200' : 'bg-slate-800 text-slate-400'}`}>
                  {c.ok ? <Check size={16} className="text-emerald-400" /> : <X size={16} className="text-slate-500" />}
                  <c.icon size={15} />
                  {c.text}
                </li>
              ))}
            </ul>
            <button onClick={() => setStage('quiz')} autoFocus className="mt-6 inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-5 py-2 text-sm font-bold text-slate-950 hover:bg-cyan-400">
              Mastery check <ChevronRight size={16} />
            </button>
          </div>
        )}

        {stage === 'quiz' && question && (
          <div className="px-6 py-5">
            <p className="text-xs font-semibold text-slate-400">
              Question {q + 1} of {m.quiz.length}
            </p>
            <div className="mt-2 rounded-xl border border-slate-700 bg-slate-950/60 p-4">
              <p className="text-[11px] font-bold uppercase tracking-wider text-amber-300">Scenario</p>
              <p className="mt-1 text-sm leading-relaxed text-slate-200">{question.scenario}</p>
            </div>
            <p className="mt-4 text-base font-semibold text-white">{question.question}</p>
            <div className="mt-3 space-y-2">
              {question.options.map((opt, i) => {
                const isCorrect = i === question.correctIndex;
                const state = picked === null ? 'idle' : isCorrect ? 'correct' : picked === i ? 'wrong' : 'dim';
                return (
                  <button
                    key={opt}
                    onClick={() => choose(i)}
                    disabled={picked !== null}
                    className={`flex w-full items-start gap-3 rounded-lg border px-4 py-2.5 text-left text-sm transition-colors ${
                      state === 'idle'
                        ? 'border-slate-600 bg-slate-800/50 text-slate-100 hover:border-cyan-500 hover:bg-slate-800'
                        : state === 'correct'
                          ? 'border-emerald-500 bg-emerald-500/15 text-emerald-100'
                          : state === 'wrong'
                            ? 'border-red-500 bg-red-500/15 text-red-100'
                            : 'border-slate-700 bg-slate-800/30 text-slate-500'
                    }`}
                  >
                    <span className="font-mono text-xs text-slate-400">{String.fromCharCode(65 + i)}</span>
                    <span className="flex-1">{opt}</span>
                    {state === 'correct' && <Check size={16} className="text-emerald-400" />}
                    {state === 'wrong' && <X size={16} className="text-red-400" />}
                  </button>
                );
              })}
            </div>
            {picked !== null && (
              <div className={`mt-4 rounded-lg p-3 text-sm ${picked === question.correctIndex ? 'bg-emerald-500/10 text-emerald-100' : 'bg-amber-500/10 text-amber-100'}`}>
                <b>{picked === question.correctIndex ? 'Correct! ' : 'Not quite. '}</b>
                {question.explanation}
              </div>
            )}
            <div className="mt-4 flex justify-end">
              <button
                onClick={advance}
                disabled={picked === null}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-4 py-2 text-sm font-bold text-slate-950 hover:bg-cyan-400 disabled:opacity-30"
              >
                {q < m.quiz.length - 1 ? 'Next question' : 'See summary card'} <ChevronRight size={16} />
              </button>
            </div>
          </div>
        )}

        {stage === 'summary' && (
          <div className="space-y-4 px-6 py-5">
            <div className="flex items-center justify-between">
              <p className="text-sm text-slate-300">
                Mastery check: <b className="text-white">{correct}/{m.quiz.length}</b> correct
              </p>
              {result && <Stars n={result.stars} />}
            </div>
            <RedBlueCard summary={m.summary} title={`Red Team vs. Blue Team: ${m.title}`} />
            <p className="text-center text-xs text-slate-400">📘 Saved to your Field Manual (open it from the Glossary button anytime).</p>
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-700 pt-4">
              <button onClick={openMap} className="flex items-center gap-1.5 rounded-lg px-3 py-2 text-sm text-slate-400 hover:bg-slate-800 hover:text-white">
                <MapIcon size={15} /> Campaign map
              </button>
              <div className="flex items-center gap-2">
                <button onClick={startDefense} className="flex items-center gap-1.5 rounded-lg px-3 py-2 text-sm text-slate-300 ring-1 ring-slate-600 hover:bg-slate-800">
                  <RotateCcw size={15} /> {result && result.stars < 3 ? 'Replay for 3 stars' : 'Replay defense'}
                </button>
                {next ? (
                  <button onClick={() => openMission(next.id)} className="flex items-center gap-1.5 rounded-lg bg-cyan-500 px-4 py-2 text-sm font-bold text-slate-950 hover:bg-cyan-400">
                    Next: Mission {next.id} <ChevronRight size={16} />
                  </button>
                ) : (
                  <button onClick={openMap} className="flex items-center gap-1.5 rounded-lg bg-amber-400 px-4 py-2 text-sm font-bold text-slate-950 hover:bg-amber-300">
                    <Trophy size={15} /> Campaign complete!
                  </button>
                )}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
