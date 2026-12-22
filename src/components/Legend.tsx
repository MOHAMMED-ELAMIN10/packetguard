import { PACKET_COLORS, PACKET_LABELS, STATUS_COLORS } from './theme';
import type { PacketKind } from '../types/network';

const KINDS: PacketKind[] = ['normal', 'encrypted', 'malicious', 'suspicious', 'neutralized'];
const RINGS: Array<[string, string]> = [
  ['Healthy', STATUS_COLORS.healthy],
  ['Under attack', STATUS_COLORS.attacked],
  ['Protected', STATUS_COLORS.protected],
  ['Infected', STATUS_COLORS.infected],
  ['Contained', STATUS_COLORS.isolated],
];

/** Small color key pinned to the bottom-left of the network map. */
export function Legend() {
  return (
    <div className="pointer-events-none absolute bottom-3 left-3 z-10 rounded-lg border border-slate-800 bg-slate-950/80 px-3 py-2 text-[10px] text-slate-300">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className="font-semibold uppercase tracking-wider text-slate-500">Packets</span>
        {KINDS.map((k) => (
          <span key={k} className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-full" style={{ background: PACKET_COLORS[k] }} />
            {PACKET_LABELS[k]}
          </span>
        ))}
        <span className="flex items-center gap-1">
          <span className="font-bold text-red-400">✕</span> Dropped
        </span>
      </div>
      <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className="font-semibold uppercase tracking-wider text-slate-500">Nodes</span>
        {RINGS.map(([l, c]) => (
          <span key={l} className="flex items-center gap-1">
            <span className="h-2.5 w-2.5 rounded-full border-2" style={{ borderColor: c }} />
            {l}
          </span>
        ))}
      </div>
    </div>
  );
}
