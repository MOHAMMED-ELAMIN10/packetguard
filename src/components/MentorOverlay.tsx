import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { ChevronLeft, ChevronRight, MousePointerClick, Rocket, Sparkles, Zap } from 'lucide-react';
import { engine, useEngineVersion } from '../engine/engineInstance';
import { useGame } from '../store/gameStore';
import type { TutorialStep } from '../types/network';

export function AriaAvatar({ size = 36 }: { size?: number }) {
  return (
    <div
      className="relative shrink-0 rounded-full bg-gradient-to-br from-violet-500 via-fuchsia-500 to-cyan-400 p-[2px] shadow-lg shadow-violet-900/50"
      style={{ width: size, height: size }}
      aria-hidden
    >
      <div className="flex h-full w-full items-center justify-center rounded-full bg-slate-950">
        <svg viewBox="0 0 24 24" width={size * 0.6} height={size * 0.6}>
          <rect x="4" y="6" width="16" height="12" rx="5" fill="none" stroke="#c4b5fd" strokeWidth="1.8" />
          <circle cx="9.5" cy="12" r="1.7" fill="#67e8f9" />
          <circle cx="14.5" cy="12" r="1.7" fill="#67e8f9" />
          <path d="M12 6V3.5" stroke="#c4b5fd" strokeWidth="1.8" strokeLinecap="round" />
          <circle cx="12" cy="3" r="1.2" fill="#f0abfc" />
        </svg>
      </div>
    </div>
  );
}

function stepDone(step: TutorialStep): boolean {
  const a = step.advance;
  switch (a.type) {
    case 'inspectKind':
      return a.kinds.some((k) => engine.inspectedKinds.has(k));
    case 'inspectTag':
      return engine.inspectedTags.has(a.tag);
    case 'inspectNode':
      return engine.inspectedNodes.has(a.nodeId);
    case 'attack':
      return engine.attackActive;
    case 'next':
      return false;
  }
}

function waitingText(step: TutorialStep): string | null {
  const a = step.advance;
  switch (a.type) {
    case 'inspectKind':
      return a.kinds.includes('malicious') ? 'Waiting: click a red or amber packet…' : 'Waiting: click a moving green or cyan packet…';
    case 'inspectTag':
      return 'Waiting: click the highlighted kind of packet…';
    case 'inspectNode': {
      const n = engine.nodes.get(a.nodeId);
      return `Waiting: click the ${n?.label ?? 'highlighted'} node…`;
    }
    default:
      return null;
  }
}

/** Dimmed spotlight ring around the element a tutorial step points at. */
function Spotlight({ target }: { target: string | undefined }) {
  const [rect, setRect] = useState<DOMRect | null>(null);
  useLayoutEffect(() => {
    if (!target) {
      setRect(null);
      return;
    }
    let raf = 0;
    const tick = () => {
      const el = document.querySelector(`[data-tour="${target}"]`);
      const r = el?.getBoundingClientRect() ?? null;
      setRect((prev) => {
        if (!r) return null;
        if (prev && Math.abs(prev.x - r.x) < 1 && Math.abs(prev.y - r.y) < 1 && Math.abs(prev.width - r.width) < 1 && Math.abs(prev.height - r.height) < 1) return prev;
        return r;
      });
      raf = window.setTimeout(tick, 250) as unknown as number;
    };
    tick();
    return () => window.clearTimeout(raf);
  }, [target]);
  if (!rect || target === 'canvas') return null;
  return (
    <div
      className="pointer-events-none fixed z-30 rounded-xl ring-2 ring-cyan-400 transition-all duration-300"
      style={{
        left: rect.left - 4,
        top: rect.top - 4,
        width: rect.width + 8,
        height: rect.height + 8,
        boxShadow: '0 0 0 9999px rgba(2,6,23,0.45), 0 0 24px rgba(34,211,238,0.6)',
      }}
    />
  );
}

export function MentorOverlay() {
  useEngineVersion();
  const missionId = useGame((s) => s.missionId);
  const index = useGame((s) => s.tutorialIndex);
  const setIndex = useGame((s) => s.setTutorialIndex);
  const startDefense = useGame((s) => s.startDefense);
  const simple = useGame((s) => s.explainSimply);
  const toggleSimple = useGame((s) => s.toggleExplainSimply);
  const closeInspector = useGame((s) => s.closeInspector);
  const setConsoleTab = useGame((s) => s.setConsoleTab);
  const mission = engine.mission;
  const steps = mission?.tutorial ?? [];
  const step = steps[index];
  const advancing = useRef(false);

  // Switch the console tab to whatever the step points at.
  useEffect(() => {
    if (!step) return;
    if (step.target === 'feed') setConsoleTab('traffic');
    if (step.target === 'console') setConsoleTab('defense');
  }, [step, setConsoleTab]);

  // Auto-advance interactive steps once the player has done the thing.
  const done = step ? stepDone(step) : false;
  useEffect(() => {
    if (!step || step.advance.type === 'next' || !done || advancing.current) return;
    advancing.current = true;
    const t = window.setTimeout(() => {
      advancing.current = false;
      setIndex(Math.min(index + 1, steps.length - 1));
    }, step.advance.type === 'attack' ? 300 : 900);
    return () => {
      window.clearTimeout(t);
      advancing.current = false;
    };
  }, [done, step, index, setIndex, steps.length]);

  if (!mission || !step || mission.id !== missionId) return null;
  const isLast = index === steps.length - 1;
  const waiting = waitingText(step);

  const launch = () => {
    closeInspector();
    engine.startAttack();
    engine.setSpeed(0.5);
  };

  return (
    <>
      <Spotlight target={step.target === 'mentor' ? undefined : step.target} />
      <div data-tour="mentor" key={index} className="animate-slide-up relative z-40 rounded-xl border border-violet-500/40 bg-slate-900/95 p-4 shadow-xl shadow-violet-950/40">
        <div className="flex items-start gap-3">
          <AriaAvatar />
          <div className="min-w-0 flex-1">
            <div className="flex items-center justify-between">
              <p className="text-[10px] font-bold uppercase tracking-widest text-violet-300">
                Walkthrough · {index + 1}/{steps.length}
              </p>
              <button
                onClick={toggleSimple}
                className={`flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-semibold ring-1 ${simple ? 'bg-violet-500 text-white ring-violet-400' : 'text-violet-200 ring-violet-500/50 hover:bg-violet-500/20'}`}
              >
                <Sparkles size={10} /> Explain Simply
              </button>
            </div>
            <h3 className="mt-1 text-[15px] font-semibold text-white">{step.title}</h3>
            <p className="mt-1.5 text-[13px] leading-relaxed text-slate-200">{simple ? step.simple : step.text}</p>
          </div>
        </div>

        <div className="mt-2 h-1 overflow-hidden rounded-full bg-slate-800">
          <div className="h-full bg-gradient-to-r from-violet-500 to-cyan-400 transition-all" style={{ width: `${((index + 1) / steps.length) * 100}%` }} />
        </div>

        {waiting && !done && (
          <p className="mt-3 flex items-center gap-2 rounded-lg bg-cyan-500/10 px-3 py-2 text-xs font-medium text-cyan-200">
            <MousePointerClick size={14} className="animate-pulse" /> {waiting}
          </p>
        )}
        {waiting && done && <p className="mt-3 rounded-lg bg-emerald-500/10 px-3 py-2 text-xs font-medium text-emerald-300">Nice! Moving on…</p>}

        <div className="mt-3 flex items-center justify-between gap-2">
          <button
            onClick={() => setIndex(Math.max(0, index - 1))}
            disabled={index === 0}
            className="flex items-center gap-1 rounded-md px-2 py-1.5 text-xs text-slate-400 hover:bg-slate-800 hover:text-white disabled:opacity-30"
          >
            <ChevronLeft size={14} /> Back
          </button>
          <div className="flex items-center gap-2">
            {!isLast && (
              <button onClick={startDefense} className="rounded-md px-2 py-1.5 text-[11px] text-slate-500 hover:text-slate-300">
                Skip to defense
              </button>
            )}
            {step.advance.type === 'attack' && !engine.attackActive && (
              <button onClick={launch} className="flex items-center gap-1.5 rounded-md bg-red-600 px-3 py-1.5 text-xs font-semibold text-white shadow-lg shadow-red-900/50 hover:bg-red-500">
                <Zap size={14} /> Launch simulated attack (0.5x)
              </button>
            )}
            {step.advance.type === 'next' && !isLast && (
              <button onClick={() => setIndex(index + 1)} className="flex items-center gap-1 rounded-md bg-violet-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-violet-500">
                Next <ChevronRight size={14} />
              </button>
            )}
            {isLast && (
              <button onClick={startDefense} className="flex items-center gap-1.5 rounded-md bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white shadow-lg shadow-cyan-900/50 hover:bg-cyan-500">
                <Rocket size={14} /> Start Defense Mission
              </button>
            )}
          </div>
        </div>
      </div>
    </>
  );
}
