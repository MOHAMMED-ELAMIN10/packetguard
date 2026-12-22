import { useState } from 'react';
import { ArrowDown, ArrowUp, Lock, Play, Plus, Shield, Trash2, TriangleAlert } from 'lucide-react';
import { engine, useEngineVersion } from '../engine/engineInstance';
import { isValidPort, isValidSource } from '../engine/firewall';
import type { DefenseDef, FirewallAction, RuleProtocol } from '../types/network';
import { useGame } from '../store/gameStore';
import { CATEGORY_META } from './theme';

function DefenseCard({ d, disabled }: { d: DefenseDef; disabled: boolean }) {
  const simple = useGame((s) => s.explainSimply);
  const active = engine.defenses.has(d.id);
  const wrongActive = active && !d.correct;
  const meta = CATEGORY_META[d.category];
  const Icon = meta.icon;
  return (
    <div
      className={`rounded-lg border p-2.5 transition-colors ${
        wrongActive ? 'border-red-500/60 bg-red-500/10' : active ? 'border-cyan-500/60 bg-cyan-500/10' : 'border-slate-700 bg-slate-800/40'
      }`}
    >
      <div className="flex items-start gap-2">
        <Icon size={16} className={`mt-0.5 shrink-0 ${meta.color}`} />
        <div className="min-w-0 flex-1">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[13px] font-semibold leading-tight text-slate-100">{d.label}</span>
            {d.kind === 'toggle' ? (
              <button
                role="switch"
                aria-checked={active}
                aria-label={d.label}
                disabled={disabled}
                onClick={() => engine.toggleDefense(d.id)}
                className={`relative h-5 w-9 shrink-0 rounded-full transition-colors disabled:cursor-not-allowed disabled:opacity-40 ${
                  active ? (wrongActive ? 'bg-red-500' : 'bg-cyan-500') : 'bg-slate-600'
                }`}
              >
                <span className={`absolute top-0.5 h-4 w-4 rounded-full bg-white shadow transition-all ${active ? 'left-[18px]' : 'left-0.5'}`} />
              </button>
            ) : (
              <button
                disabled={disabled}
                onClick={() => engine.toggleDefense(d.id)}
                className="flex shrink-0 items-center gap-1 rounded-md bg-rose-600 px-2 py-1 text-[11px] font-semibold text-white hover:bg-rose-500 disabled:cursor-not-allowed disabled:opacity-40"
              >
                <Play size={11} /> {active ? 'Run again' : 'Run'}
              </button>
            )}
          </div>
          <p className="mt-1 text-[11px] leading-snug text-slate-400">{simple ? d.simple : d.description}</p>
          {wrongActive && (
            <p className="mt-1 flex items-center gap-1 text-[11px] font-semibold text-red-300">
              <TriangleAlert size={11} /> Causing collateral damage
            </p>
          )}
        </div>
      </div>
    </div>
  );
}

function RuleBuilder({ disabled, firewallLabel }: { disabled: boolean; firewallLabel: string }) {
  const [action, setAction] = useState<FirewallAction>('DENY');
  const [src, setSrc] = useState('*');
  const [port, setPort] = useState('');
  const [proto, setProto] = useState<RuleProtocol>('TCP');
  const [error, setError] = useState<string | null>(null);

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    const s = src.trim() || '*';
    const p = port.trim() || '*';
    if (!isValidSource(s)) return setError('Source must be *, an IPv4 address (203.0.113.66) or CIDR (10.0.0.0/8).');
    if (!isValidPort(p)) return setError('Port must be * or a number from 1 to 65535.');
    setError(null);
    engine.addRule({ action, srcIp: s === 'any' ? '*' : s, destPort: p === 'any' ? '*' : p, protocol: proto });
    setPort('');
  };

  const input = 'w-full rounded-md border border-slate-600 bg-slate-950 px-2 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-500 focus:outline-none disabled:opacity-40';

  return (
    <section className="rounded-lg border border-orange-500/30 bg-orange-500/5 p-2.5">
      <h4 className="mb-1 flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-orange-300">
        <Shield size={13} /> Firewall Rule Builder
      </h4>
      <p className="mb-2 text-[11px] leading-snug text-slate-400">
        Applied at <b className="text-slate-300">{firewallLabel}</b>. Top-to-bottom, first match wins, default ALLOW. Replies to allowed connections pass (stateful).
      </p>
      <form onSubmit={submit} className="grid grid-cols-[72px_1fr_64px_64px] gap-1.5">
        <label className="text-[10px] uppercase text-slate-500">Action</label>
        <label className="text-[10px] uppercase text-slate-500">Src IP</label>
        <label className="text-[10px] uppercase text-slate-500">Dst Port</label>
        <label className="text-[10px] uppercase text-slate-500">Proto</label>
        <select aria-label="Rule action" disabled={disabled} value={action} onChange={(e) => setAction(e.target.value as FirewallAction)} className={input}>
          <option>DENY</option>
          <option>ALLOW</option>
        </select>
        <input aria-label="Source IP" disabled={disabled} value={src} onChange={(e) => setSrc(e.target.value)} placeholder="* or 203.0.113.66" className={input} />
        <input aria-label="Destination port" disabled={disabled} value={port} onChange={(e) => setPort(e.target.value)} placeholder="*" className={input} />
        <select aria-label="Protocol" disabled={disabled} value={proto} onChange={(e) => setProto(e.target.value as RuleProtocol)} className={input}>
          <option>TCP</option>
          <option>UDP</option>
          <option>ICMP</option>
          <option>ANY</option>
        </select>
        <button
          type="submit"
          disabled={disabled}
          className="col-span-4 mt-1 flex items-center justify-center gap-1 rounded-md bg-orange-600 py-1.5 text-xs font-semibold text-white hover:bg-orange-500 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <Plus size={13} /> Add rule
        </button>
      </form>
      {error && <p className="mt-1.5 text-[11px] text-red-300">{error}</p>}
      <div className="mt-2 space-y-1">
        {engine.rules.length === 0 && <p className="text-[11px] italic text-slate-500">No rules yet: everything is allowed.</p>}
        {engine.rules.map((r, i) => (
          <div key={r.id} className="flex items-center gap-1.5 rounded-md bg-slate-900/80 px-2 py-1 font-mono text-[11px]">
            <span className="text-slate-500">#{r.id}</span>
            <span className={`rounded px-1 font-bold ${r.action === 'DENY' ? 'bg-red-500/20 text-red-300' : 'bg-emerald-500/20 text-emerald-300'}`}>{r.action}</span>
            <span className="flex-1 truncate text-slate-200">
              {r.srcIp} → :{r.destPort} {r.protocol}
            </span>
            <button disabled={disabled || i === 0} onClick={() => engine.moveRule(r.id, -1)} className="text-slate-500 hover:text-white disabled:opacity-30" aria-label="Move rule up">
              <ArrowUp size={12} />
            </button>
            <button disabled={disabled || i === engine.rules.length - 1} onClick={() => engine.moveRule(r.id, 1)} className="text-slate-500 hover:text-white disabled:opacity-30" aria-label="Move rule down">
              <ArrowDown size={12} />
            </button>
            <button disabled={disabled} onClick={() => engine.removeRule(r.id)} className="text-slate-500 hover:text-red-400 disabled:opacity-30" aria-label="Delete rule">
              <Trash2 size={12} />
            </button>
          </div>
        ))}
      </div>
    </section>
  );
}

export function DefenseConsole() {
  useEngineVersion();
  const phase = useGame((s) => s.phase);
  const mission = engine.mission;
  if (!mission) return null;
  const disabled = phase === 'walkthrough' || phase === 'briefing' || engine.outcome !== 'running';
  const fw = mission.topology.nodes.find((n) => n.firewall);

  return (
    <div className="space-y-2 p-3" data-tour="console">
      {phase === 'walkthrough' && (
        <div className="flex gap-2 rounded-lg border border-slate-700 bg-slate-800/60 p-2 text-[11px] text-slate-300">
          <Lock size={14} className="mt-0.5 shrink-0 text-slate-400" />
          Defenses unlock in Phase 3. Preview them here so you know what's in your toolkit.
        </div>
      )}
      {mission.defenses.map((d) => (
        <DefenseCard key={d.id} d={d} disabled={disabled} />
      ))}
      {fw && <RuleBuilder disabled={disabled} firewallLabel={fw.label} />}
    </div>
  );
}
