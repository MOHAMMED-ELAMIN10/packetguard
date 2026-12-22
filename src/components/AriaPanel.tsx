import { useState } from 'react';
import { Check, Circle, Clock, FlaskConical, Lightbulb, ShieldCheck, Star } from 'lucide-react';
import { engine, useEngineVersion } from '../engine/engineInstance';
import { useGame, type Phase } from '../store/gameStore';
import type { MentorTone } from '../types/network';
import { AriaAvatar, MentorOverlay } from './MentorOverlay';

const PHASES: Array<{ key: Phase; label: string }> = [
  { key: 'briefing', label: 'Briefing' },
  { key: 'walkthrough', label: 'Walkthrough' },
  { key: 'defense', label: 'Defense' },
  { key: 'debrief', label: 'Debrief' },
];

const TONE: Record<MentorTone, string> = {
  info: 'border-slate-600 text-slate-300',
  warn: 'border-amber-500 text-amber-200',
  success: 'border-emerald-500 text-emerald-200',
  error: 'border-red-500 text-red-200',
};

function PhaseStepper({ phase }: { phase: Phase }) {
  const idx = PHASES.findIndex((p) => p.key === phase);
  return (
    <ol className="flex items-center gap-1">
      {PHASES.map((p, i) => (
        <li key={p.key} className="flex items-center gap-1">
          <span
            className={`flex h-5 items-center rounded-full px-2 text-[10px] font-semibold ${
              i === idx ? 'bg-cyan-500 text-slate-950' : i < idx ? 'bg-cyan-500/20 text-cyan-300' : 'bg-slate-800 text-slate-500'
            }`}
          >
            {i + 1}. {p.label}
          </span>
        </li>
      ))}
    </ol>
  );
}

function ObjectiveRow({ id, text, hint1, hint2, done }: { id: string; text: string; hint1: string; hint2: string; done: boolean }) {
  const [hints, setHints] = useState(0);
  return (
    <li className={`rounded-lg border px-2.5 py-2 ${done ? 'border-emerald-500/40 bg-emerald-500/10' : 'border-slate-700 bg-slate-800/40'}`}>
      <div className="flex items-start gap-2">
        {done ? <Check size={15} className="mt-0.5 shrink-0 text-emerald-400" /> : <Circle size={15} className="mt-0.5 shrink-0 text-slate-500" />}
        <span className={`flex-1 text-[12.5px] leading-snug ${done ? 'text-emerald-200' : 'text-slate-100'}`}>{text}</span>
        {!done && (
          <button
            onClick={() => setHints((h) => Math.min(2, h + 1))}
            disabled={hints >= 2}
            className="flex shrink-0 items-center gap-0.5 rounded px-1.5 py-0.5 text-[10px] font-semibold text-amber-300 ring-1 ring-amber-500/40 hover:bg-amber-500/10 disabled:opacity-40"
            aria-label={`Show hint for ${id}`}
          >
            <Lightbulb size={10} /> Hint {Math.min(2, hints + 1)}
          </button>
        )}
      </div>
      {!done && hints >= 1 && <p className="ml-6 mt-1.5 text-[11px] leading-snug text-amber-200/90">💡 {hint1}</p>}
      {!done && hints >= 2 && <p className="ml-6 mt-1 text-[11px] font-medium leading-snug text-amber-100">🔧 {hint2}</p>}
    </li>
  );
}

function Messages({ limit }: { limit: number }) {
  const msgs = engine.messages.slice(-limit).reverse();
  if (msgs.length === 0) return null;
  return (
    <div className="space-y-1.5">
      {msgs.map((m) => (
        <p key={m.id} className={`border-l-2 pl-2 text-[11.5px] leading-snug ${TONE[m.tone]}`}>
          {m.text}
        </p>
      ))}
    </div>
  );
}

export function AriaPanel() {
  useEngineVersion();
  const phase = useGame((s) => s.phase);
  const endless = useGame((s) => s.endless);
  const wave = useGame((s) => s.wave);
  const mission = engine.mission;
  if (!mission) return null;

  return (
    <section className="flex max-h-[52%] min-h-0 shrink-0 flex-col border-b border-slate-800 bg-slate-950/60">
      <header className="flex items-center gap-2 border-b border-slate-800 px-3 py-2">
        <AriaAvatar size={30} />
        <div className="min-w-0 flex-1">
          <p className="text-[13px] font-semibold text-white">ARIA — SOC Instructor</p>
          {phase === 'sandbox' ? (
            <p className="flex items-center gap-1 text-[10px] font-semibold text-fuchsia-300">
              <FlaskConical size={11} /> SOC Sandbox {endless ? `· Endless Wave ${wave}` : '· free play'}
            </p>
          ) : (
            <PhaseStepper phase={phase} />
          )}
        </div>
      </header>

      <div className="min-h-0 flex-1 space-y-3 overflow-y-auto p-3">
        {phase === 'walkthrough' && <MentorOverlay />}

        {phase === 'defense' && (
          <>
            <div className="flex items-center justify-between text-[11px] text-slate-400">
              <span className="flex items-center gap-1 font-semibold uppercase tracking-wider text-cyan-300">
                <ShieldCheck size={13} /> Mission objectives
              </span>
              <span className="flex items-center gap-2">
                <span className={`flex items-center gap-1 ${engine.phaseTime > mission.parTime ? 'text-amber-300' : ''}`}>
                  <Clock size={11} /> {Math.floor(engine.phaseTime)}s / par {mission.parTime}s
                </span>
                <span className={`flex items-center gap-1 ${engine.falsePositives > 0 ? 'text-red-300' : ''}`}>
                  <Star size={11} /> {engine.falsePositives} false positive{engine.falsePositives === 1 ? '' : 's'}
                </span>
              </span>
            </div>
            <ul className="space-y-1.5">
              {mission.objectives.map((o) => (
                <ObjectiveRow key={o.id} id={o.id} text={o.text} hint1={o.hint1} hint2={o.hint2} done={!!engine.objectiveStatus[o.id]} />
              ))}
            </ul>
            <Messages limit={4} />
          </>
        )}

        {phase === 'sandbox' && (
          <>
            <p className="text-[12px] leading-relaxed text-slate-300">
              {endless
                ? 'Endless Wave: a random attack hits a fresh network every 40 seconds. Your health carries over. How many waves can you survive?'
                : 'Sandbox: pick any attack above the map, start or stop it, and try any defense, even the wrong ones, to see exactly what happens. Meters never fail here.'}
            </p>
            <Messages limit={5} />
          </>
        )}
      </div>
    </section>
  );
}
