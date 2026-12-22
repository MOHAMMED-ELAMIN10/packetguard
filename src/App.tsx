import { useEffect } from 'react';
import { Radio, ShieldHalf } from 'lucide-react';
import { useGame } from './store/gameStore';
import { TopBar } from './components/TopBar';
import { NetworkCanvas } from './components/NetworkCanvas';
import { PacketInspector } from './components/PacketInspector';
import { NodeInspector } from './components/NodeInspector';
import { DefenseConsole } from './components/DefenseConsole';
import { TrafficFeed } from './components/TrafficFeed';
import { AriaPanel } from './components/AriaPanel';
import { BriefingModal } from './components/BriefingModal';
import { QuizModal } from './components/QuizModal';
import { GlossaryDrawer } from './components/GlossaryDrawer';
import { CampaignMap } from './components/CampaignMap';
import { SandboxBar } from './components/SandboxBar';
import { OutcomeOverlay } from './components/OutcomeOverlay';
import { Legend } from './components/Legend';

function ConsoleTabs() {
  const tab = useGame((s) => s.consoleTab);
  const setTab = useGame((s) => s.setConsoleTab);
  const tabs = [
    { key: 'defense' as const, label: 'Defense Controls', icon: ShieldHalf },
    { key: 'traffic' as const, label: 'Live Traffic Feed', icon: Radio },
  ];
  return (
    <section className="flex min-h-0 flex-1 flex-col">
      <div className="flex shrink-0 border-b border-slate-800" role="tablist">
        {tabs.map((t) => (
          <button
            key={t.key}
            role="tab"
            aria-selected={tab === t.key}
            onClick={() => setTab(t.key)}
            className={`flex flex-1 items-center justify-center gap-1.5 py-2 text-xs font-semibold transition-colors ${
              tab === t.key ? 'border-b-2 border-cyan-400 bg-slate-900 text-cyan-200' : 'border-b-2 border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <t.icon size={13} /> {t.label}
          </button>
        ))}
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto">{tab === 'defense' ? <DefenseConsole /> : <TrafficFeed />}</div>
    </section>
  );
}

export default function App() {
  const phase = useGame((s) => s.phase);
  const boot = useGame((s) => s.boot);

  useEffect(() => {
    boot();
  }, [boot]);

  return (
    <div className="flex h-screen min-w-[1024px] flex-col overflow-hidden bg-slate-950 text-slate-100">
      <TopBar />
      {phase === 'map' ? (
        <CampaignMap />
      ) : (
        <div className="flex min-h-0 flex-1">
          <main className="flex min-w-0 flex-1 overflow-hidden">
            <div className="relative min-w-0 flex-1 overflow-hidden">
              <NetworkCanvas />
              {phase === 'sandbox' && <SandboxBar />}
              <Legend />
              <OutcomeOverlay />
            </div>
            <NodeInspector />
            <PacketInspector />
          </main>
          <aside className="flex w-[380px] shrink-0 flex-col border-l border-slate-800 bg-slate-950 xl:w-[420px]">
            <AriaPanel />
            <ConsoleTabs />
          </aside>
        </div>
      )}
      {phase === 'briefing' && <BriefingModal />}
      {phase === 'debrief' && <QuizModal />}
      <GlossaryDrawer />
    </div>
  );
}
