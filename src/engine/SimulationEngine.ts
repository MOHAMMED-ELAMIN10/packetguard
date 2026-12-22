/**
 * SimulationEngine — a pure TypeScript simulation of a small network.
 *
 * It owns packets, meters, defenses, firewall rules and the traffic log, and it
 * knows nothing about React. The canvas drives it through step(realDt); React
 * components subscribe for throttled change notifications and read its fields.
 */
import type {
  DefenseDef,
  EngineMode,
  FirewallProbe,
  FirewallRule,
  Gauge,
  InspectorSection,
  MentorTone,
  MissionConfig,
  NetworkLink,
  NetworkNode,
  NodeStatus,
  PacketFields,
  PacketKind,
  PacketTemplate,
  SimContext,
  StreamSpec,
} from '../types/network';
import { describeRule, evaluate } from './firewall';

export type EngineEvent =
  | 'ping'
  | 'inspect'
  | 'alert'
  | 'objective'
  | 'success'
  | 'error'
  | 'fail'
  | 'click'
  | 'block';

export interface LivePacket {
  id: number;
  streamId: string;
  kind: PacketKind;
  legit: boolean;
  fields: PacketFields;
  tags: string[];
  template: PacketTemplate;
  path: string[];
  seg: number;
  t: number;
  isReply: boolean;
  state: 'moving' | 'dropped';
  fade: number;
  dropReason?: string;
  dropNode?: string;
  /** Last rendered position in canvas pixels (written by the renderer, used for hit tests). */
  px: number;
  py: number;
}

export interface LogEntry {
  id: number;
  time: number;
  src: string;
  dst: string;
  proto: string;
  info: string;
  kind: PacketKind;
  dropped?: boolean;
  snapshot?: InspectedPacket;
}

export interface InspectedPacket {
  kind: PacketKind;
  legit: boolean;
  fields: PacketFields;
  tags: string[];
  explain: string;
  simple: string;
  danger?: string;
  pathLabels: string[];
  isReply: boolean;
  dropReason?: string;
}

export interface MentorMessage {
  id: number;
  time: number;
  text: string;
  tone: MentorTone;
}

export interface MissionResult {
  stars: number;
  elapsed: number;
  minHealth: number;
  minConf: number;
  falsePositives: number;
  uptimeStar: boolean;
  speedStar: boolean;
  cleanStar: boolean;
}

export type Outcome = 'running' | 'success' | 'failed';

const BASE_SPEED = 0.34; // normalized distance per simulated second
const MAX_PACKETS = 280;
const MAX_LOG = 220;
const MAX_MESSAGES = 40;
/** Global damage scale: tuned so a beginner has roughly a minute before an unanswered attack wins. */
const DAMAGE_SCALE = 0.5;

let packetSeq = 1;
let logSeq = 1;
let msgSeq = 1;

export class SimulationEngine {
  mission: MissionConfig | null = null;
  mode: EngineMode = 'idle';
  nodes = new Map<string, NetworkNode>();
  packets: LivePacket[] = [];
  logs: LogEntry[] = [];
  messages: MentorMessage[] = [];

  speed = 1;
  frozen = false;
  selectedPacketId: number | null = null;

  time = 0;
  attackActive = false;
  attackTime = 0;
  phaseTime = 0;

  health = 100;
  conf = 100;
  minHealth = 100;
  minConf = 100;
  private sinceDamage = 10;
  failEnabled = true;

  state: Record<string, number> = {};
  defenses = new Set<string>();
  rules: FirewallRule[] = [];
  private ruleSeq = 1;

  inspectedKinds = new Set<PacketKind>();
  inspectedTags = new Set<string>();
  inspectedNodes = new Set<string>();

  objectiveStatus: Record<string, boolean> = {};
  private objectiveEverDone = new Set<string>();
  falsePositives = 0;
  private collateralRules = new Set<number>();
  private ruleWarnCooldown = new Map<number, number>();

  outcome: Outcome = 'running';
  result: MissionResult | null = null;

  version = 0;
  private listeners = new Set<() => void>();
  private lastNotify = 0;
  private streamAcc = new Map<string, number>();
  onEvent: ((e: EngineEvent) => void) | null = null;

  /* ------------------------------------------------------------------ */
  /* Subscription                                                        */
  /* ------------------------------------------------------------------ */

  subscribe = (fn: () => void): (() => void) => {
    this.listeners.add(fn);
    return () => {
      this.listeners.delete(fn);
    };
  };

  getVersion = (): number => this.version;

  notify(force = false): void {
    const now = performance.now();
    if (!force && now - this.lastNotify < 100) return;
    this.lastNotify = now;
    this.version++;
    for (const l of this.listeners) l();
  }

  private emit(e: EngineEvent): void {
    this.onEvent?.(e);
  }

  /* ------------------------------------------------------------------ */
  /* Lifecycle                                                           */
  /* ------------------------------------------------------------------ */

  load(mission: MissionConfig, mode: EngineMode, opts: { keepMeters?: boolean } = {}): void {
    this.mission = mission;
    this.mode = mode;
    this.nodes = new Map(mission.topology.nodes.map((n) => [n.id, n]));
    this.packets = [];
    this.logs = [];
    this.messages = [];
    this.streamAcc.clear();
    this.time = 0;
    this.phaseTime = 0;
    this.frozen = false;
    this.selectedPacketId = null;
    this.speed = 1;
    this.failEnabled = mode === 'defense';
    this.resetDefenseState();
    this.attackActive = mode === 'sandbox';
    this.attackTime = 0;
    if (!opts.keepMeters) {
      this.health = 100;
      this.conf = 100;
    }
    this.minHealth = this.health;
    this.minConf = this.conf;
    this.notify(true);
  }

  private resetDefenseState(): void {
    if (!this.mission) return;
    this.state = this.mission.behavior.initState();
    this.defenses = new Set();
    this.rules = [];
    this.ruleSeq = 1;
    this.inspectedKinds = new Set();
    this.inspectedTags = new Set();
    this.inspectedNodes = new Set();
    this.objectiveStatus = {};
    this.objectiveEverDone = new Set();
    this.falsePositives = 0;
    this.collateralRules = new Set();
    this.ruleWarnCooldown = new Map();
    this.outcome = 'running';
    this.result = null;
    this.sinceDamage = 10;
  }

  /** Begin Phase 3: fresh meters, no defenses, live attack. */
  startDefense(): void {
    if (!this.mission) return;
    this.mode = 'defense';
    this.failEnabled = true;
    this.resetDefenseState();
    this.packets = [];
    this.logs = [];
    this.streamAcc.clear();
    this.health = 100;
    this.conf = 100;
    this.minHealth = 100;
    this.minConf = 100;
    this.phaseTime = 0;
    this.attackActive = true;
    this.attackTime = 0;
    this.frozen = false;
    this.selectedPacketId = null;
    this.speed = 1;
    this.messages = [];
    this.say(this.mission.defenseIntro, 'warn');
    this.emit('alert');
    this.notify(true);
  }

  startAttack(): void {
    if (this.attackActive) return;
    this.attackActive = true;
    this.attackTime = 0;
    this.emit('alert');
    this.notify(true);
  }

  stopAttack(): void {
    this.attackActive = false;
    this.attackTime = 0;
    if (this.mission) {
      const fresh = this.mission.behavior.initState();
      this.state = fresh;
    }
    this.notify(true);
  }

  setSpeed(s: number): void {
    this.speed = s;
    this.notify(true);
  }

  /* ------------------------------------------------------------------ */
  /* Context passed to mission behaviors                                 */
  /* ------------------------------------------------------------------ */

  get ctx(): SimContext {
    return {
      state: this.state,
      defenses: this.defenses,
      rules: this.rules,
      attackActive: this.attackActive,
      mode: this.mode,
      time: this.time,
      attackTime: this.attackTime,
      inspectedTags: this.inspectedTags,
      inspectedKinds: this.inspectedKinds,
      inspectedNodes: this.inspectedNodes,
      has: (id: string) => this.defenses.has(id),
      damage: (h: number, c: number) => this.damage(h, c),
      log: (src, dst, proto, info, kind) => this.addLog({ src, dst, proto, info, kind }),
      say: (text, tone = 'info') => this.say(text, tone),
      blocks: (probe: FirewallProbe) => evaluate(this.rules, probe) !== null,
    };
  }

  damage(h: number, c: number): void {
    if (this.mode === 'walkthrough' || this.mode === 'idle') return;
    if (this.outcome !== 'running') return;
    if (h > 0 || c > 0) this.sinceDamage = 0;
    this.health = Math.max(0, Math.min(100, this.health - h * DAMAGE_SCALE));
    this.conf = Math.max(0, Math.min(100, this.conf - c * DAMAGE_SCALE));
    this.minHealth = Math.min(this.minHealth, this.health);
    this.minConf = Math.min(this.minConf, this.conf);
  }

  say(text: string, tone: MentorTone = 'info'): void {
    this.messages.push({ id: msgSeq++, time: this.time, text, tone });
    if (this.messages.length > MAX_MESSAGES) this.messages.shift();
    this.notify(true);
  }

  addLog(e: Omit<LogEntry, 'id' | 'time'>): void {
    this.logs.push({ id: logSeq++, time: this.time, ...e });
    if (this.logs.length > MAX_LOG) this.logs.splice(0, this.logs.length - MAX_LOG);
  }

  /* ------------------------------------------------------------------ */
  /* Main loop                                                           */
  /* ------------------------------------------------------------------ */

  step(realDt: number): void {
    if (!this.mission) return;
    const clamped = Math.min(realDt, 0.05);
    // Dropped-packet fade animations keep playing in real time even when paused.
    for (const p of this.packets) if (p.state === 'dropped') p.fade -= clamped;
    this.packets = this.packets.filter((p) => p.state === 'moving' || p.fade > 0);

    if (this.frozen || this.speed === 0 || this.outcome !== 'running') {
      this.notify();
      return;
    }
    const dt = clamped * this.speed;
    this.time += dt;
    this.phaseTime += dt;
    if (this.attackActive) this.attackTime += dt;
    this.sinceDamage += dt;

    const ctx = this.ctx;
    const behavior = this.mission.behavior;
    behavior.update?.(ctx, dt);

    // Ongoing collateral from wrong defenses that stay switched on.
    for (const d of this.activeDefenseDefs()) {
      if (!d.correct && d.collateral?.healthPerSec) this.damage(d.collateral.healthPerSec * dt, 0);
    }

    // Spawn packets for every active stream.
    const streams = behavior.streams(ctx);
    for (const s of streams) this.spawnFromStream(s, dt);

    this.movePackets(dt);

    // Passive recovery when nothing has hurt the network for a moment.
    if ((this.mode === 'defense' || this.mode === 'sandbox') && this.sinceDamage > 2) {
      this.health = Math.min(100, this.health + 2.2 * dt);
      this.conf = Math.min(100, this.conf + 0.8 * dt);
    }

    if (this.mode === 'defense') this.evaluateObjectives();

    if (this.failEnabled && (this.health <= 0 || this.conf <= 0) && this.outcome === 'running') {
      this.outcome = 'failed';
      this.say(
        this.health <= 0
          ? 'Network availability hit 0%. Services are down. Take a breath: review the hints, then retry the defense.'
          : 'Data confidentiality hit 0%. The attacker has everything they wanted. Review the hints and retry.',
        'error',
      );
      this.emit('fail');
      this.notify(true);
      return;
    }
    this.notify();
  }

  private activeDefenseDefs(): DefenseDef[] {
    if (!this.mission) return [];
    return this.mission.defenses.filter((d) => this.defenses.has(d.id));
  }

  private spawnFromStream(s: StreamSpec, dt: number): void {
    let acc = this.streamAcc.get(s.id);
    if (acc === undefined) acc = Math.random();
    acc += s.rate * dt;
    while (acc >= 1) {
      acc -= 1;
      if (this.packets.length >= MAX_PACKETS) {
        acc = 0;
        break;
      }
      const tpl = typeof s.template === 'function' ? s.template() : s.template;
      this.spawn(s.id, s.path, tpl, false);
    }
    this.streamAcc.set(s.id, acc);
  }

  spawn(streamId: string, path: string[], tpl: PacketTemplate, isReply: boolean): LivePacket | null {
    if (path.length < 2) return null;
    for (const id of path) if (!this.nodes.has(id)) return null;
    const p: LivePacket = {
      id: packetSeq++,
      streamId,
      kind: tpl.kind,
      legit: tpl.legit,
      fields: tpl.fields,
      tags: tpl.tags ?? [],
      template: tpl,
      path,
      seg: 0,
      t: 0,
      isReply,
      state: 'moving',
      fade: 0,
      px: -100,
      py: -100,
    };
    this.packets.push(p);
    this.addLog({
      src: tpl.fields.srcIp,
      dst: tpl.fields.dstIp,
      proto: tpl.fields.protocol,
      info: tpl.fields.info,
      kind: tpl.kind,
      snapshot: this.snapshot(p),
    });
    return p;
  }

  private movePackets(dt: number): void {
    const ctx = this.ctx;
    const toSpawn: Array<[string, string[], PacketTemplate, boolean]> = [];
    for (const p of this.packets) {
      if (p.state !== 'moving') continue;
      const a = this.nodes.get(p.path[p.seg])!;
      const b = this.nodes.get(p.path[p.seg + 1])!;
      const len = Math.max(0.05, Math.hypot(b.x - a.x, b.y - a.y));
      p.t += (dt * BASE_SPEED) / len;
      if (p.t < 1) continue;

      // Arrived at node b.
      p.t = 0;
      p.seg += 1;
      const nodeId = b.id;
      const isFinal = p.seg >= p.path.length - 1;
      const tpl = p.template;

      if (tpl.blockAt === nodeId) {
        this.drop(p, nodeId, tpl.blockReason ?? 'Dropped by a defense.');
        if (tpl.dropImpact) this.damage(tpl.dropImpact.health ?? 0, tpl.dropImpact.conf ?? 0);
        if (!tpl.legit) this.emit('block');
        continue;
      }

      if (!isFinal && b.firewall && !p.isReply) {
        const rule = evaluate(this.rules, {
          srcIp: p.fields.srcIp,
          dstPort: p.fields.dstPort,
          transport: p.fields.transport,
        });
        if (rule) {
          this.drop(p, nodeId, `Firewall ${describeRule(rule)}`);
          if (p.legit) this.collateralFromRule(rule, p);
          else this.emit('block');
          if (tpl.rejectReply) {
            const back = p.path.slice(0, p.seg + 1).reverse();
            toSpawn.push([p.streamId + ':rej', back, tpl.rejectReply, true]);
          }
          continue;
        }
      }

      if (isFinal) {
        p.state = 'dropped';
        p.fade = 0;
        if (tpl.impact) this.damage(tpl.impact.health ?? 0, tpl.impact.conf ?? 0);
        this.mission?.behavior.onArrive?.(ctx, { fields: p.fields, effect: tpl.effect, tags: p.tags }, nodeId);
        if (tpl.reply) {
          toSpawn.push([p.streamId + ':reply', [...p.path].reverse(), tpl.reply, true]);
        }
      }
    }
    for (const [id, path, tpl, rep] of toSpawn) this.spawn(id, path, tpl, rep);
    this.packets = this.packets.filter((p) => p.state === 'moving' || p.fade > 0);
  }

  private drop(p: LivePacket, nodeId: string, reason: string): void {
    p.state = 'dropped';
    p.fade = 0.9;
    p.dropReason = reason;
    p.dropNode = nodeId;
    const node = this.nodes.get(nodeId);
    this.addLog({
      src: p.fields.srcIp,
      dst: p.fields.dstIp,
      proto: p.fields.protocol,
      info: `DROPPED at ${node?.label ?? nodeId}: ${reason}`,
      kind: p.legit ? 'suspicious' : 'neutralized',
      dropped: true,
      snapshot: { ...this.snapshot(p), dropReason: reason },
    });
  }

  private collateralFromRule(rule: FirewallRule, p: LivePacket): void {
    this.damage(1.6, 0);
    if (!this.collateralRules.has(rule.id)) {
      this.collateralRules.add(rule.id);
      if (this.mode === 'defense') this.falsePositives++;
    }
    const last = this.ruleWarnCooldown.get(rule.id) ?? -999;
    if (this.time - last > 8) {
      this.ruleWarnCooldown.set(rule.id, this.time);
      const desc = p.template.legitDesc ?? p.fields.info;
      this.say(
        `Collateral damage: rule ${describeRule(rule)} just dropped legitimate traffic (${desc}). ` +
          `A good rule stops the attacker without stopping your users. Make it more specific or delete it in the rule list.`,
        'error',
      );
      this.emit('error');
    }
  }

  /* ------------------------------------------------------------------ */
  /* Player actions                                                      */
  /* ------------------------------------------------------------------ */

  toggleDefense(id: string): void {
    if (!this.mission || this.outcome !== 'running') return;
    const def = this.mission.defenses.find((d) => d.id === id);
    if (!def) return;
    const ctx = this.ctx;
    if (def.kind === 'action') {
      this.defenses.add(id);
      this.mission.behavior.onAction?.(ctx, id);
      this.reactToDefense(def);
    } else if (this.defenses.has(id)) {
      this.defenses.delete(id);
      this.say(`${def.label} switched off.`, 'info');
    } else {
      this.defenses.add(id);
      this.reactToDefense(def);
    }
    this.emit('click');
    this.notify(true);
  }

  private reactToDefense(def: DefenseDef): void {
    if (!def.correct) {
      if (this.mode === 'defense') this.falsePositives++;
      if (def.collateral?.oneTimeHealth) this.damage(def.collateral.oneTimeHealth, 0);
      this.say(def.collateral?.text ?? `${def.label} does not address this attack.`, 'error');
      this.emit('error');
    } else {
      this.say(`${def.label} is now active.`, 'success');
    }
  }

  addRule(rule: Omit<FirewallRule, 'id'>): FirewallRule {
    const full: FirewallRule = { ...rule, id: this.ruleSeq++ };
    this.rules.push(full);
    const note = this.mission?.behavior.onRuleAdded?.(this.ctx, full);
    this.say(`Firewall rule added: ${describeRule(full)}.${note ? ' ' + note : ''}`, 'info');
    this.emit('click');
    this.notify(true);
    return full;
  }

  removeRule(id: number): void {
    this.rules = this.rules.filter((r) => r.id !== id);
    this.say(`Firewall rule #${id} removed.`, 'info');
    this.emit('click');
    this.notify(true);
  }

  moveRule(id: number, dir: -1 | 1): void {
    const i = this.rules.findIndex((r) => r.id === id);
    const j = i + dir;
    if (i < 0 || j < 0 || j >= this.rules.length) return;
    const copy = [...this.rules];
    [copy[i], copy[j]] = [copy[j], copy[i]];
    this.rules = copy;
    this.notify(true);
  }

  /* ------------------------------------------------------------------ */
  /* Inspection                                                          */
  /* ------------------------------------------------------------------ */

  snapshot(p: LivePacket): InspectedPacket {
    return {
      kind: p.kind,
      legit: p.legit,
      fields: p.fields,
      tags: p.tags,
      explain: p.template.explain,
      simple: p.template.simple,
      danger: p.template.danger,
      pathLabels: p.path.map((id) => this.nodes.get(id)?.label ?? id),
      isReply: p.isReply,
      dropReason: p.dropReason,
    };
  }

  markInspected(pkt: InspectedPacket): void {
    this.inspectedKinds.add(pkt.kind);
    for (const t of pkt.tags) this.inspectedTags.add(t);
    this.emit('inspect');
    this.notify(true);
  }

  selectPacket(id: number): InspectedPacket | null {
    const p = this.packets.find((x) => x.id === id);
    if (!p) return null;
    this.selectedPacketId = id;
    this.frozen = true;
    const snap = this.snapshot(p);
    this.markInspected(snap);
    return snap;
  }

  clearSelection(): void {
    this.selectedPacketId = null;
    this.frozen = false;
    this.notify(true);
  }

  markNodeInspected(id: string): void {
    this.inspectedNodes.add(id);
    this.emit('inspect');
    this.notify(true);
  }

  /* ------------------------------------------------------------------ */
  /* Derived views for rendering                                         */
  /* ------------------------------------------------------------------ */

  nodeStatus(id: string): NodeStatus {
    const node = this.nodes.get(id);
    if (!node || !this.mission) return 'neutral';
    const custom = this.mission.behavior.nodeStatus?.(this.ctx, id);
    if (custom) return custom;
    if (node.type === 'attacker' || node.type === 'bot' || node.type === 'c2') {
      return this.attackActive ? 'attacked' : 'neutral';
    }
    if (node.firewall && this.rules.length > 0) return 'protected';
    return 'healthy';
  }

  nodeDetails(id: string): InspectorSection[] {
    if (!this.mission) return [];
    return this.mission.behavior.nodeDetails?.(this.ctx, id) ?? [];
  }

  extraLinks(): NetworkLink[] {
    if (!this.mission) return [];
    return this.mission.behavior.links?.(this.ctx) ?? [];
  }

  gauges(): Gauge[] {
    if (!this.mission) return [];
    return this.mission.behavior.gauges?.(this.ctx) ?? [];
  }

  /* ------------------------------------------------------------------ */
  /* Objectives & scoring                                                */
  /* ------------------------------------------------------------------ */

  private evaluateObjectives(): void {
    if (!this.mission || this.outcome !== 'running') return;
    const ctx = this.ctx;
    let all = true;
    for (const o of this.mission.objectives) {
      const ok = o.check(ctx);
      this.objectiveStatus[o.id] = ok;
      if (ok && !this.objectiveEverDone.has(o.id)) {
        this.objectiveEverDone.add(o.id);
        this.say(`Objective complete: ${o.text}`, 'success');
        this.emit('objective');
      }
      if (!ok) all = false;
    }
    if (all) this.finish();
  }

  private finish(): void {
    if (!this.mission) return;
    const elapsed = this.phaseTime;
    const uptimeStar = Math.min(this.minHealth, this.minConf) >= 50;
    const speedStar = elapsed <= this.mission.parTime;
    const cleanStar = this.falsePositives === 0;
    const stars = Math.max(1, 3 - [uptimeStar, speedStar, cleanStar].filter((x) => !x).length);
    this.result = {
      stars,
      elapsed,
      minHealth: this.minHealth,
      minConf: this.minConf,
      falsePositives: this.falsePositives,
      uptimeStar,
      speedStar,
      cleanStar,
    };
    this.outcome = 'success';
    this.say('All objectives complete. The attack is contained. Great defending!', 'success');
    this.emit('success');
    this.notify(true);
  }
}
