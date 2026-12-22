import { BookOpen, Database, HeartPulse, Layers, Map as MapIcon, Pause, Sparkles, Volume2, VolumeX } from 'lucide-react';
import { engine, useEngineVersion } from '../engine/engineInstance';
import { MISSIONS } from '../data/missions';
import { useGame } from '../store/gameStore';

function Meter({ label, value, icon: Icon }: { label: string; value: number; icon: typeof HeartPulse }) {
  const v = Math.round(value);
  const color = v > 60 ? 'bg-emerald-500' : v > 30 ? 'bg-amber-500' : 'bg-red-500';
  const text = v > 60 ? 'text-emerald-300' : v > 30 ? 'text-amber-300' : 'text-red-300';
  return (
    <div className="w-[132px]" title={label}>
      <div className="flex items-center justify-between text-[10px] font-semibold uppercase tracking-wide text-slate-400">
        <span className="flex items-center gap-1">
          <Icon size={11} /> {label}
        </span>
        <span className={`font-mono ${text}`}>{v}%</span>
      </div>
      <div className="mt-0.5 h-2 overflow-hidden rounded-full bg-slate-800">
        <div className={`h-full rounded-full transition-all duration-300 ${color}`} style={{ width: `${v}%` }} />
      </div>
    </div>
  );
}

const SPEEDS: Array<{ v: number; label: string }> = [
  { v: 0, label: 'Pause' },
  { v: 0.5, label: '0.5x' },
  { v: 1, label: '1x' },
  { v: 2, label: '2x' },
];

export function TopBar() {
  useEngineVersion();
  const phase = useGame((s) => s.phase);
  const missionId = useGame((s) => s.missionId);
  const highest = useGame((s) => s.highestUnlocked);
  const muted = useGame((s) => s.muted);
  const simple = useGame((s) => s.explainSimply);
  const openMission = useGame((s) => s.openMission);
  const openMap = useGame((s) => s.openMap);
  const openGlossary = useGame((s) => s.openGlossary);
  const toggleMute = useGame((s) => s.toggleMute);
  const toggleSimple = useGame((s) => s.toggleExplainSimply);
  const inGame = phase !== 'map';
  const mission = engine.mission;

  return (
    <header className="flex h-14 shrink-0 items-center gap-3 border-b border-slate-800 bg-slate-950 px-3">
      <button onClick={openMap} className="flex items-center gap-2 rounded-lg pr-1 hover:opacity-90" title="Campaign map">
        <svg viewBox="0 0 32 32" width="28" height="28" aria-hidden>
          <path d="M16 2 4 7v8c0 7.5 5.1 13.4 12 15 6.9-1.6 12-7.5 12-15V7z" fill="#0891b2" />
          <path d="M16 5.2 7 9v6c0 5.7 3.8 10.3 9 11.7 5.2-1.4 9-6 9-11.7V9z" fill="#020617" />
          <circle cx="16" cy="15" r="2.4" fill="#22d3ee" />
          <path d="M10 15h3.6M18.4 15H22M16 9v3.6M16 17.4V21" stroke="#22d3ee" strokeWidth="1.6" strokeLinecap="round" />
        </svg>
        <div className="hidden leading-none xl:block">
          <p className="text-sm font-bold text-white">PacketGuard</p>
          <p className="text-[10px] text-cyan-400">Network Defense Academy</p>
        </div>
      </button>

      <select
        aria-label="Select mission"
        value={phase === 'sandbox' || phase === 'map' ? '' : missionId}
        onChange={(e) => e.target.value && openMission(Number(e.target.value))}
        className="max-w-[230px] rounded-lg border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
      >
        <option value="" disabled>
          {phase === 'sandbox' ? 'Sandbox mode' : 'Choose a mission…'}
        </option>
        {MISSIONS.map((m) => (
          <option key={m.id} value={m.id} disabled={m.id > highest}>
            {m.id > highest ? '🔒 ' : ''}M{m.id} · {m.title}
          </option>
        ))}
      </select>

      {inGame && mission && (
        <span className="hidden items-center gap-1 rounded-md bg-violet-500/15 px-2 py-1 text-[11px] font-semibold text-violet-200 ring-1 ring-violet-500/30 lg:flex" title={mission.osi.label}>
          <Layers size={12} /> OSI {mission.osi.layers}
        </span>
      )}

      <div className="flex-1" />

      {inGame && (
        <div className="flex items-center gap-3" data-tour="meters">
          <Meter label="Health" value={engine.health} icon={HeartPulse} />
          <Meter label="Confid." value={engine.conf} icon={Database} />
        </div>
      )}

      {inGame && (
        <div className="flex items-center rounded-lg border border-slate-700 bg-slate-900 p-0.5" data-tour="speed" role="group" aria-label="Simulation speed">
          {SPEEDS.map((s) => {
            const active = engine.speed === s.v;
            return (
              <button
                key={s.v}
                onClick={() => {
                  if (engine.frozen) return;
                  engine.setSpeed(s.v);
                }}
                className={`flex h-7 items-center gap-1 rounded-md px-2 text-[11px] font-semibold ${active ? 'bg-cyan-500 text-slate-950' : 'text-slate-300 hover:bg-slate-800'}`}
                title={s.v === 0 ? 'Pause' : `Speed ${s.label}`}
              >
                {s.v === 0 ? <Pause size={12} /> : s.label}
              </button>
            );
          })}
        </div>
      )}

      <button
        onClick={toggleSimple}
        className={`flex h-8 items-center gap-1 rounded-lg px-2 text-[11px] font-semibold ring-1 ${simple ? 'bg-violet-500 text-white ring-violet-400' : 'text-violet-200 ring-violet-500/40 hover:bg-violet-500/15'}`}
        title="Explain Simply: zero-jargon explanations everywhere"
      >
        <Sparkles size={13} /> <span className="hidden 2xl:inline">Explain Simply</span>
      </button>
      <button onClick={() => openGlossary('glossary')} className="flex h-8 items-center gap-1 rounded-lg px-2 text-[11px] font-semibold text-slate-200 ring-1 ring-slate-700 hover:bg-slate-800" title="Glossary & Field Manual">
        <BookOpen size={14} /> <span className="hidden xl:inline">Glossary</span>
      </button>
      {inGame && (
        <button onClick={openMap} className="flex h-8 w-8 items-center justify-center rounded-lg text-slate-300 ring-1 ring-slate-700 hover:bg-slate-800" title="Campaign map">
          <MapIcon size={14} />
        </button>
      )}
      <button
        onClick={toggleMute}
        className="flex h-8 w-8 items-center justify-center rounded-lg text-slate-300 ring-1 ring-slate-700 hover:bg-slate-800"
        title={muted ? 'Unmute sound effects' : 'Mute sound effects'}
        aria-label={muted ? 'Unmute' : 'Mute'}
      >
        {muted ? <VolumeX size={14} /> : <Volume2 size={14} />}
      </button>
    </header>
  );
}
