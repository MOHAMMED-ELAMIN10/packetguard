import type { DefenseCategory, MissionIcon, NodeStatus, PacketKind } from '../types/network';
import {
  Bug,
  Ear,
  Eye,
  Globe,
  Hourglass,
  KeyRound,
  Network,
  Radar,
  Server,
  Shield,
  Shuffle,
  Siren,
  VenetianMask,
  Waves,
  type LucideIcon,
} from 'lucide-react';

export const PACKET_COLORS: Record<PacketKind, string> = {
  normal: '#22c55e',
  encrypted: '#22d3ee',
  malicious: '#ef4444',
  suspicious: '#f59e0b',
  neutralized: '#94a3b8',
};

export const PACKET_LABELS: Record<PacketKind, string> = {
  normal: 'Normal',
  encrypted: 'Encrypted',
  malicious: 'Malicious',
  suspicious: 'Suspicious',
  neutralized: 'Neutralized',
};

export const STATUS_COLORS: Record<NodeStatus, string> = {
  healthy: '#10b981',
  attacked: '#ef4444',
  protected: '#22d3ee',
  infected: '#d946ef',
  isolated: '#f59e0b',
  offline: '#475569',
  neutral: '#64748b',
};

export const STATUS_LABELS: Record<NodeStatus, string> = {
  healthy: 'Healthy',
  attacked: 'Under attack',
  protected: 'Protected',
  infected: 'Infected',
  isolated: 'Isolated / contained',
  offline: 'Offline',
  neutral: 'Idle',
};

export const KIND_TEXT: Record<PacketKind, string> = {
  normal: 'text-emerald-400',
  encrypted: 'text-cyan-300',
  malicious: 'text-red-400',
  suspicious: 'text-amber-400',
  neutralized: 'text-slate-400',
};

export const KIND_BG: Record<PacketKind, string> = {
  normal: 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40',
  encrypted: 'bg-cyan-500/15 text-cyan-200 ring-cyan-500/40',
  malicious: 'bg-red-500/15 text-red-300 ring-red-500/40',
  suspicious: 'bg-amber-500/15 text-amber-300 ring-amber-500/40',
  neutralized: 'bg-slate-500/15 text-slate-300 ring-slate-500/40',
};

export const MISSION_ICONS: Record<MissionIcon, LucideIcon> = {
  radar: Radar,
  ear: Ear,
  shuffle: Shuffle,
  globe: Globe,
  hourglass: Hourglass,
  waves: Waves,
  masks: VenetianMask,
  bug: Bug,
};

export const CATEGORY_META: Record<DefenseCategory, { label: string; icon: LucideIcon; color: string }> = {
  firewall: { label: 'Firewall', icon: Shield, color: 'text-orange-300' },
  crypto: { label: 'Encryption', icon: KeyRound, color: 'text-cyan-300' },
  network: { label: 'Network', icon: Network, color: 'text-violet-300' },
  host: { label: 'Host', icon: Server, color: 'text-sky-300' },
  detection: { label: 'Detection', icon: Eye, color: 'text-emerald-300' },
  response: { label: 'Response', icon: Siren, color: 'text-rose-300' },
};
