import { useEffect } from 'react';
import { Infinity as InfinityIcon, Play, RotateCcw, Square } from 'lucide-react';
import { engine, useEngineVersion } from '../engine/engineInstance';
import { MISSIONS } from '../data/missions';
import { useGame } from '../store/gameStore';
import { MISSION_ICONS } from './theme';

const WAVE_SECONDS = 40;

export function SandboxBar() {
  useEngineVersion();
  const current = useGame((s) => s.sandboxMission);
  const endless = useGame((s) => s.endless);
  const wave = useGame((s) => s.wave);
  const setSandboxMission = useGame((s) => s.setSandboxMission);
  const setEndless = useGame((s) => s.setEndless);
  const nextWave = useGame((s) => s.nextWave);

  // Endless wave progression: survive WAVE_SECONDS, then a new random attack arrives.
  const elapsed = engine.attackTime;
  useEffect(() => {
    if (!endless || engine.outcome !== 'running') return;
    if (elapsed >= WAVE_SECONDS) {
      const choices = MISSIONS.filter((m) => m.id !== current);
      nextWave(choices[Math.floor(Math.random() * choices.length)].id);
    }
  }, [elapsed, endless, current, nextWave]);

  return (
    <div className="absolute left-3 right-3 top-3 z-10 flex flex-wrap items-center gap-2 rounded-xl border border-fuchsia-500/30 bg-slate-950/90 p-2 shadow-xl">
      <span className="px-1 text-[10px] font-bold uppercase tracking-widest text-fuchsia-300">Spawn attack</span>
      <div className="flex flex-wrap gap-1">
        {MISSIONS.map((m) => {
          const Icon = MISSION_ICONS[m.icon];
          const active = m.id === current;
          return (
            <button
              key={m.id}
              disabled={endless}
              onClick={() => setSandboxMission(m.id)}
              title={m.title}
              className={`flex items-center gap-1 rounded-md px-2 py-1 text-[11px] font-semibold disabled:cursor-not-allowed ${
                active ? 'bg-fuchsia-500 text-white' : 'text-slate-300 ring-1 ring-slate-700 hover:bg-slate-800 disabled:opacity-40'
              }`}
            >
              <Icon size={12} /> M{m.id}
            </button>
          );
        })}
      </div>
      <div className="flex-1" />
      {!endless && (
        <>
          {engine.attackActive ? (
            <button onClick={() => engine.stopAttack()} className="flex items-center gap-1 rounded-md bg-slate-700 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-slate-600">
              <Square size={11} /> Stop attack
            </button>
          ) : (
            <button onClick={() => engine.startAttack()} className="flex items-center gap-1 rounded-md bg-red-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-red-500">
              <Play size={11} /> Start attack
            </button>
          )}
          <button onClick={() => setSandboxMission(current)} className="flex items-center gap-1 rounded-md px-2 py-1 text-[11px] text-slate-300 ring-1 ring-slate-700 hover:bg-slate-800" title="Reset network and defenses">
            <RotateCcw size={11} /> Reset
          </button>
        </>
      )}
      {endless && (
        <span className="rounded-md bg-fuchsia-500/15 px-2 py-1 font-mono text-[11px] text-fuchsia-200">
          Wave {wave} · next in {Math.max(0, Math.ceil(WAVE_SECONDS - elapsed))}s
        </span>
      )}
      <button
        onClick={() => setEndless(!endless)}
        className={`flex items-center gap-1 rounded-md px-2.5 py-1 text-[11px] font-semibold ${endless ? 'bg-fuchsia-500 text-white' : 'text-fuchsia-200 ring-1 ring-fuchsia-500/50 hover:bg-fuchsia-500/15'}`}
      >
        <InfinityIcon size={12} /> {endless ? 'Stop Endless' : 'Endless Wave'}
      </button>
    </div>
  );
}
