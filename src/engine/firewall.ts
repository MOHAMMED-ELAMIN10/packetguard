import type { FirewallProbe, FirewallRule } from '../types/network';

/** Convert dotted IPv4 to an unsigned 32-bit integer. Returns null when invalid. */
export function ipToInt(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let out = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n > 255) return null;
    out = out * 256 + n;
  }
  return out >>> 0;
}

/** Validates a rule's source field: '*', a single IPv4, or IPv4 CIDR. */
export function isValidSource(src: string): boolean {
  const s = src.trim();
  if (s === '*' || s.toLowerCase() === 'any') return true;
  const [ip, bits] = s.split('/');
  if (ipToInt(ip) === null) return false;
  if (bits === undefined) return true;
  if (!/^\d{1,2}$/.test(bits)) return false;
  return Number(bits) <= 32;
}

export function isValidPort(port: string): boolean {
  const p = port.trim();
  if (p === '*' || p.toLowerCase() === 'any') return true;
  if (!/^\d{1,5}$/.test(p)) return false;
  const n = Number(p);
  return n >= 1 && n <= 65535;
}

export function sourceMatches(ruleSrc: string, ip: string): boolean {
  const s = ruleSrc.trim();
  if (s === '*' || s.toLowerCase() === 'any') return true;
  const target = ipToInt(ip);
  if (target === null) return false;
  const [base, bitsText] = s.split('/');
  const baseInt = ipToInt(base);
  if (baseInt === null) return false;
  const bits = bitsText === undefined ? 32 : Number(bitsText);
  if (bits === 0) return true;
  const mask = bits === 32 ? 0xffffffff : (~((1 << (32 - bits)) - 1)) >>> 0;
  return ((baseInt & mask) >>> 0) === ((target & mask) >>> 0);
}

export function ruleMatches(rule: FirewallRule, probe: FirewallProbe): boolean {
  if (!sourceMatches(rule.srcIp, probe.srcIp)) return false;
  const port = rule.destPort.trim();
  if (port !== '*' && port.toLowerCase() !== 'any') {
    if (probe.dstPort === undefined || Number(port) !== probe.dstPort) return false;
  }
  if (rule.protocol !== 'ANY') {
    if (probe.transport !== rule.protocol) return false;
  }
  return true;
}

/** First-match evaluation with an implicit default ALLOW. Returns the matching DENY rule, if any. */
export function evaluate(rules: readonly FirewallRule[], probe: FirewallProbe): FirewallRule | null {
  if (probe.transport === 'L2') return null;
  for (const rule of rules) {
    if (ruleMatches(rule, probe)) {
      return rule.action === 'DENY' ? rule : null;
    }
  }
  return null;
}

export function describeRule(rule: FirewallRule): string {
  const src = rule.srcIp === '*' ? 'any source' : rule.srcIp;
  const port = rule.destPort === '*' ? 'any port' : `port ${rule.destPort}`;
  const proto = rule.protocol === 'ANY' ? 'any protocol' : rule.protocol;
  return `#${rule.id} ${rule.action} ${src} → ${port} (${proto})`;
}
