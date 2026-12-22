/**
 * Tiny procedural Web Audio synthesizer. No audio files are used.
 */
import type { EngineEvent } from './SimulationEngine';

type Voice = { freq: number; endFreq?: number; dur: number; type: OscillatorType; gain: number; delay?: number };

const SOUNDS: Record<EngineEvent, Voice[]> = {
  ping: [{ freq: 1320, dur: 0.05, type: 'sine', gain: 0.04 }],
  click: [{ freq: 660, dur: 0.04, type: 'triangle', gain: 0.05 }],
  inspect: [
    { freq: 880, dur: 0.06, type: 'sine', gain: 0.06 },
    { freq: 1320, dur: 0.08, type: 'sine', gain: 0.05, delay: 0.05 },
  ],
  block: [{ freq: 420, endFreq: 220, dur: 0.07, type: 'square', gain: 0.018 }],
  alert: [
    { freq: 520, dur: 0.16, type: 'sawtooth', gain: 0.05 },
    { freq: 390, dur: 0.2, type: 'sawtooth', gain: 0.05, delay: 0.18 },
  ],
  objective: [
    { freq: 660, dur: 0.1, type: 'triangle', gain: 0.07 },
    { freq: 990, dur: 0.14, type: 'triangle', gain: 0.07, delay: 0.09 },
  ],
  success: [
    { freq: 523, dur: 0.14, type: 'triangle', gain: 0.08 },
    { freq: 659, dur: 0.14, type: 'triangle', gain: 0.08, delay: 0.12 },
    { freq: 784, dur: 0.14, type: 'triangle', gain: 0.08, delay: 0.24 },
    { freq: 1047, dur: 0.3, type: 'triangle', gain: 0.08, delay: 0.36 },
  ],
  error: [{ freq: 220, endFreq: 140, dur: 0.25, type: 'square', gain: 0.04 }],
  fail: [
    { freq: 330, endFreq: 220, dur: 0.3, type: 'sawtooth', gain: 0.06 },
    { freq: 220, endFreq: 110, dur: 0.45, type: 'sawtooth', gain: 0.06, delay: 0.28 },
  ],
};

class Synth {
  private ctx: AudioContext | null = null;
  muted = false;
  private lastPlayed = new Map<EngineEvent, number>();

  private ensure(): AudioContext | null {
    if (typeof window === 'undefined') return null;
    if (!this.ctx) {
      const Ctor = window.AudioContext ?? (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
      if (!Ctor) return null;
      this.ctx = new Ctor();
    }
    if (this.ctx.state === 'suspended') void this.ctx.resume();
    return this.ctx;
  }

  play(name: EngineEvent): void {
    if (this.muted) return;
    const now = performance.now();
    const minGap = name === 'block' || name === 'ping' ? 120 : 60;
    if (now - (this.lastPlayed.get(name) ?? 0) < minGap) return;
    this.lastPlayed.set(name, now);
    const ctx = this.ensure();
    if (!ctx) return;
    for (const v of SOUNDS[name]) {
      const start = ctx.currentTime + (v.delay ?? 0);
      const osc = ctx.createOscillator();
      const g = ctx.createGain();
      osc.type = v.type;
      osc.frequency.setValueAtTime(v.freq, start);
      if (v.endFreq) osc.frequency.exponentialRampToValueAtTime(v.endFreq, start + v.dur);
      g.gain.setValueAtTime(0.0001, start);
      g.gain.exponentialRampToValueAtTime(v.gain, start + 0.01);
      g.gain.exponentialRampToValueAtTime(0.0001, start + v.dur);
      osc.connect(g).connect(ctx.destination);
      osc.start(start);
      osc.stop(start + v.dur + 0.02);
    }
  }
}

export const synth = new Synth();
