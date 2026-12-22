import { FlaskConical, GraduationCap, Infinity as InfinityIcon, Lock, RotateCcw } from 'lucide-react';
import { MISSIONS } from '../data/missions';
import { useGame } from '../store/gameStore';
import { Stars } from './QuizModal';
import { MISSION_ICONS } from './theme';

export function CampaignMap() {
  const highest = useGame((s) => s.highestUnlocked);
  const stars = useGame((s) => s.stars);
  const completed = useGame((s) => s.completed);
  const bestWave = useGame((s) => s.bestWave);
  const openMission = useGame((s) => s.openMission);
  const openSandbox = useGame((s) => s.openSandbox);
  const resetProgress = useGame((s) => s.resetProgress);
  const totalStars = Object.values(stars).reduce((a, b) => a + b, 0);

  return (
    <div className="flex-1 overflow-y-auto">
      <div className="mx-auto max-w-6xl px-6 py-8">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <p className="flex items-center gap-1.5 text-xs font-bold uppercase tracking-widest text-cyan-400">
              <GraduationCap size={14} /> Network Defense Academy
            </p>
            <h1 className="mt-1 text-3xl font-bold text-white">Campaign Map</h1>
            <p className="mt-1 max-w-2xl text-sm text-slate-400">
              Eight guided missions from Layer 2 to Layer 7. Each one teaches how normal traffic works, lets you watch the attack in slow motion, then puts you in the SOC chair to stop it.
            </p>
          </div>
          <div className="flex items-center gap-4 rounded-xl border border-slate-700 bg-slate-900/70 px-4 py-3">
            <div>
              <p className="text-[10px] uppercase tracking-wider text-slate-500">Completed</p>
              <p className="text-lg font-bold text-white">{completed.length}/8</p>
            </div>
            <div>
              <p className="text-[10px] uppercase tracking-wider text-slate-500">Stars</p>
              <p className="text-lg font-bold text-amber-300">{totalStars}/24</p>
            </div>
          </div>
        </div>

        <div className="mt-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {MISSIONS.map((m) => {
            const locked = m.id > highest;
            const Icon = MISSION_ICONS[m.icon];
            const s = stars[m.id] ?? 0;
            return (
              <button
                key={m.id}
                disabled={locked}
                onClick={() => openMission(m.id)}
                className={`group relative flex flex-col overflow-hidden rounded-xl border p-4 text-left transition-all ${
                  locked
                    ? 'cursor-not-allowed border-slate-800 bg-slate-900/40 opacity-60'
                    : 'border-slate-700 bg-slate-900/80 hover:-translate-y-0.5 hover:border-cyan-500/70 hover:shadow-lg hover:shadow-cyan-950'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-bold text-slate-500">MISSION {m.id}</span>
                  <span className="rounded bg-violet-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-violet-300">OSI {m.osi.layers}</span>
                </div>
                <div className="mt-3 flex items-center gap-3">
                  <div className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-lg ${locked ? 'bg-slate-800' : 'bg-gradient-to-br from-cyan-500/25 to-violet-500/25 ring-1 ring-cyan-500/30'}`}>
                    {locked ? <Lock size={20} className="text-slate-500" /> : <Icon size={22} className="text-cyan-200" />}
                  </div>
                  <h3 className="text-[15px] font-semibold leading-tight text-white">{m.title}</h3>
                </div>
                <p className="mt-2 line-clamp-2 text-xs text-slate-400">{m.subtitle}</p>
                <div className="mt-3 flex items-center justify-between">
                  <Stars n={s} size={15} />
                  {!locked && <span className="text-[11px] font-semibold text-cyan-300 opacity-0 transition-opacity group-hover:opacity-100">{completed.includes(m.id) ? 'Replay →' : 'Start →'}</span>}
                  {locked && <span className="text-[11px] text-slate-500">Complete M{m.id - 1}</span>}
                </div>
              </button>
            );
          })}
        </div>

        <div className="mt-6 grid gap-4 md:grid-cols-[2fr_1fr]">
          <button
            onClick={() => openSandbox()}
            className="flex items-center gap-4 rounded-xl border border-fuchsia-500/40 bg-gradient-to-r from-fuchsia-500/10 to-violet-500/10 p-5 text-left transition-all hover:border-fuchsia-400 hover:shadow-lg hover:shadow-fuchsia-950"
          >
            <div className="flex h-14 w-14 shrink-0 items-center justify-center rounded-xl bg-fuchsia-500/20 ring-1 ring-fuchsia-400/40">
              <FlaskConical size={28} className="text-fuchsia-200" />
            </div>
            <div>
              <h3 className="flex items-center gap-2 text-lg font-bold text-white">
                SOC Sandbox <span className="text-slate-500">&</span> Endless Wave <InfinityIcon size={18} className="text-fuchsia-300" />
              </h3>
              <p className="mt-0.5 text-sm text-slate-300">
                Spawn any of the 8 attacks on a test network, experiment with every defense (even the wrong ones) at your own pace, or survive randomized waves.
              </p>
              {bestWave > 0 && <p className="mt-1 text-xs font-semibold text-fuchsia-300">Best Endless run: {bestWave} wave{bestWave === 1 ? '' : 's'} survived</p>}
            </div>
          </button>
          <div className="flex flex-col justify-between rounded-xl border border-slate-800 bg-slate-900/50 p-4">
            <div>
              <h4 className="text-sm font-semibold text-white">How stars work</h4>
              <ul className="mt-1.5 space-y-1 text-xs text-slate-400">
                <li>⭐ Keep both meters above 50% (uptime)</li>
                <li>⭐ Finish within par time (speed)</li>
                <li>⭐ Zero false-positive blocks (precision)</li>
              </ul>
            </div>
            <button
              onClick={() => {
                if (window.confirm('Reset all campaign progress, stars, glossary and Field Manual?')) resetProgress();
              }}
              className="mt-3 flex items-center gap-1.5 self-start rounded-md px-2 py-1 text-[11px] text-slate-500 hover:bg-slate-800 hover:text-red-300"
            >
              <RotateCcw size={12} /> Reset progress
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
