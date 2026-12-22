import { create } from 'zustand';
import { createJSONStorage, persist } from 'zustand/middleware';
import { engine } from '../engine/engineInstance';
import { synth } from '../engine/audio';
import type { InspectedPacket, MissionResult } from '../engine/SimulationEngine';
import { MISSIONS, getMission } from '../data/missions';

export type Phase = 'map' | 'briefing' | 'walkthrough' | 'defense' | 'debrief' | 'sandbox';
export type ConsoleTab = 'defense' | 'traffic';
export type GlossaryTab = 'glossary' | 'manual';

export type InspectorState =
  | { type: 'packet'; packet: InspectedPacket; live: boolean }
  | { type: 'node'; nodeId: string }
  | null;

interface PersistedState {
  highestUnlocked: number;
  stars: Record<number, number>;
  completed: number[];
  unlockedTerms: string[];
  fieldManual: number[];
  muted: boolean;
  explainSimply: boolean;
  bestWave: number;
}

interface SessionState {
  phase: Phase;
  missionId: number;
  tutorialIndex: number;
  inspector: InspectorState;
  consoleTab: ConsoleTab;
  glossaryOpen: boolean;
  glossaryTab: GlossaryTab;
  glossaryFocus: string | null;
  lastResult: MissionResult | null;
  sandboxMission: number;
  endless: boolean;
  wave: number;
  booted: boolean;
}

interface Actions {
  boot(): void;
  openMap(): void;
  openMission(id: number): void;
  startWalkthrough(): void;
  setTutorialIndex(i: number): void;
  startDefense(): void;
  goDebrief(result: MissionResult): void;
  openSandbox(id?: number): void;
  setSandboxMission(id: number, keepMeters?: boolean): void;
  setEndless(on: boolean): void;
  nextWave(id: number): void;
  inspectPacket(packet: InspectedPacket, live: boolean): void;
  inspectNode(nodeId: string): void;
  closeInspector(): void;
  setConsoleTab(tab: ConsoleTab): void;
  openGlossary(tab?: GlossaryTab, focus?: string | null): void;
  closeGlossary(): void;
  toggleMute(): void;
  toggleExplainSimply(): void;
  resetProgress(): void;
}

export type GameStore = PersistedState & SessionState & Actions;

const initialPersisted: PersistedState = {
  highestUnlocked: 1,
  stars: {},
  completed: [],
  unlockedTerms: [],
  fieldManual: [],
  muted: false,
  explainSimply: false,
  bestWave: 0,
};

export const useGame = create<GameStore>()(
  persist(
    (set, get) => ({
      ...initialPersisted,
      phase: 'map',
      missionId: 1,
      tutorialIndex: 0,
      inspector: null,
      consoleTab: 'defense',
      glossaryOpen: false,
      glossaryTab: 'glossary',
      glossaryFocus: null,
      lastResult: null,
      sandboxMission: 1,
      endless: false,
      wave: 0,
      booted: false,

      boot() {
        if (get().booted) return;
        synth.muted = get().muted;
        set({ booted: true });
        // First visit: drop the player straight into Mission 1's briefing.
        if (get().completed.length === 0) get().openMission(1);
        else get().openMap();
      },

      openMap() {
        engine.clearSelection();
        set({ phase: 'map', inspector: null, endless: false });
      },

      openMission(id) {
        const m = getMission(id);
        engine.load(m, 'walkthrough');
        const terms = new Set(get().unlockedTerms);
        m.glossaryTerms.forEach((t) => terms.add(t));
        terms.add('false-positive');
        set({
          phase: 'briefing',
          missionId: m.id,
          tutorialIndex: 0,
          inspector: null,
          consoleTab: 'defense',
          unlockedTerms: [...terms],
          lastResult: null,
          endless: false,
        });
      },

      startWalkthrough() {
        const m = getMission(get().missionId);
        engine.load(m, 'walkthrough');
        set({ phase: 'walkthrough', tutorialIndex: 0, inspector: null, consoleTab: 'defense' });
      },

      setTutorialIndex(i) {
        set({ tutorialIndex: i });
      },

      startDefense() {
        const m = getMission(get().missionId);
        if (engine.mission?.id !== m.id) engine.load(m, 'defense');
        engine.startDefense();
        set({ phase: 'defense', inspector: null, consoleTab: 'defense' });
      },

      goDebrief(result) {
        const id = get().missionId;
        const stars = { ...get().stars, [id]: Math.max(get().stars[id] ?? 0, result.stars) };
        const completed = get().completed.includes(id) ? get().completed : [...get().completed, id];
        const fieldManual = get().fieldManual.includes(id) ? get().fieldManual : [...get().fieldManual, id];
        engine.clearSelection();
        set({
          phase: 'debrief',
          lastResult: result,
          stars,
          completed,
          fieldManual,
          inspector: null,
          highestUnlocked: Math.min(MISSIONS.length, Math.max(get().highestUnlocked, id + 1)),
        });
      },

      openSandbox(id) {
        const mid = id ?? get().sandboxMission;
        engine.load(getMission(mid), 'sandbox');
        const terms = new Set(get().unlockedTerms);
        getMission(mid).glossaryTerms.forEach((t) => terms.add(t));
        set({ phase: 'sandbox', sandboxMission: mid, inspector: null, consoleTab: 'defense', endless: false, wave: 0, unlockedTerms: [...terms] });
      },

      setSandboxMission(id, keepMeters = false) {
        engine.load(getMission(id), 'sandbox', { keepMeters });
        engine.failEnabled = get().endless;
        const terms = new Set(get().unlockedTerms);
        getMission(id).glossaryTerms.forEach((t) => terms.add(t));
        set({ sandboxMission: id, inspector: null, unlockedTerms: [...terms] });
      },

      setEndless(on) {
        if (on) {
          const id = 1 + Math.floor(Math.random() * MISSIONS.length);
          engine.load(getMission(id), 'sandbox');
          engine.failEnabled = true;
          engine.say(`Endless Wave started. Wave 1: ${getMission(id).title}. Survive 40 seconds per wave!`, 'warn');
          set({ endless: true, wave: 1, sandboxMission: id, inspector: null });
        } else {
          engine.failEnabled = false;
          set({ endless: false });
        }
      },

      nextWave(id) {
        const wave = get().wave + 1;
        engine.load(getMission(id), 'sandbox', { keepMeters: true });
        engine.failEnabled = true;
        engine.say(`Wave ${wave}: ${getMission(id).title}. New attack, new network. Defend it!`, 'warn');
        set({ wave, sandboxMission: id, inspector: null, bestWave: Math.max(get().bestWave, wave - 1) });
      },

      inspectPacket(packet, live) {
        if (!live) engine.markInspected(packet);
        set({ inspector: { type: 'packet', packet, live } });
      },

      inspectNode(nodeId) {
        if (engine.selectedPacketId !== null) engine.clearSelection();
        engine.markNodeInspected(nodeId);
        set({ inspector: { type: 'node', nodeId } });
      },

      closeInspector() {
        engine.clearSelection();
        set({ inspector: null });
      },

      setConsoleTab(tab) {
        set({ consoleTab: tab });
      },

      openGlossary(tab = 'glossary', focus = null) {
        set({ glossaryOpen: true, glossaryTab: tab, glossaryFocus: focus });
      },

      closeGlossary() {
        set({ glossaryOpen: false, glossaryFocus: null });
      },

      toggleMute() {
        const muted = !get().muted;
        synth.muted = muted;
        set({ muted });
        if (!muted) synth.play('click');
      },

      toggleExplainSimply() {
        set({ explainSimply: !get().explainSimply });
      },

      resetProgress() {
        set({ ...initialPersisted, muted: get().muted });
        get().openMission(1);
      },
    }),
    {
      name: 'packetguard-progress-v1',
      storage: createJSONStorage(() => localStorage),
      partialize: (s): PersistedState => ({
        highestUnlocked: s.highestUnlocked,
        stars: s.stars,
        completed: s.completed,
        unlockedTerms: s.unlockedTerms,
        fieldManual: s.fieldManual,
        muted: s.muted,
        explainSimply: s.explainSimply,
        bestWave: s.bestWave,
      }),
    },
  ),
);
