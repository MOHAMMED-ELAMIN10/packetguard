/**
 * The full PacketGuard campaign: 8 guided missions from Layer 2 to Layer 7.
 * Each mission is a data-driven MissionConfig (topology, tutorial, defenses,
 * objectives, packet behavior, quiz and Red/Blue summary card).
 */
import type { MissionConfig } from '../types/network';
import { mission1 } from './missions/mission1-recon';
import { mission2 } from './missions/mission2-sniffing';
import { mission3 } from './missions/mission3-arp';
import { mission4 } from './missions/mission4-dns';
import { mission5 } from './missions/mission5-synflood';
import { mission6 } from './missions/mission6-ddos';
import { mission7 } from './missions/mission7-spoofing';
import { mission8 } from './missions/mission8-worm';

export const MISSIONS: MissionConfig[] = [mission1, mission2, mission3, mission4, mission5, mission6, mission7, mission8];

export function getMission(id: number): MissionConfig {
  return MISSIONS.find((m) => m.id === id) ?? MISSIONS[0];
}
