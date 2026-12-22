import { useSyncExternalStore } from 'react';
import { SimulationEngine } from './SimulationEngine';
import { synth } from './audio';

/** The single simulation instance shared by the canvas and the UI. */
export const engine = new SimulationEngine();
engine.onEvent = (e) => synth.play(e);

/** Re-render a component whenever the engine publishes a (throttled) change. */
export function useEngineVersion(): number {
  return useSyncExternalStore(engine.subscribe, engine.getVersion, engine.getVersion);
}

// Dev-only handle for debugging the simulation from the browser console.
if (import.meta.env.DEV) {
  (window as unknown as { __packetguard?: SimulationEngine }).__packetguard = engine;
}
