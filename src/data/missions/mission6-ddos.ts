import type { MissionConfig, NetworkNode, PacketTemplate, SimContext, StreamSpec } from '../../types/network';
import { cipher, ephemeral, fields, step, tpl } from './helpers';

const WEB = '10.0.0.10';
const BOTS: Array<{ id: string; ip: string; where: string }> = [
  { id: 'b1', ip: '203.0.113.11', where: 'Compromised IP camera' },
  { id: 'b2', ip: '198.18.4.27', where: 'Infected home router' },
  { id: 'b3', ip: '192.0.2.144', where: 'Hijacked cloud VM' },
  { id: 'b4', ip: '203.0.113.201', where: 'Smart TV with default password' },
  { id: 'b5', ip: '198.18.77.3', where: 'Old NAS box' },
  { id: 'b6', ip: '192.0.2.9', where: 'Unpatched office PC' },
];
const USERS = [
  { id: 'u1', ip: '198.51.100.31', label: 'Customer (local)' },
  { id: 'u2', ip: '198.51.100.88', label: 'Customer (traveling)' },
];

const bw = (ctx: SimContext) => ctx.state.bandwidth ?? 0;

function botNode(b: (typeof BOTS)[number], i: number): NetworkNode {
  const col = i % 2;
  const row = Math.floor(i / 2);
  return {
    id: b.id,
    label: `Bot ${i + 1}`,
    type: 'bot',
    x: 0.05 + col * 0.12,
    y: 0.12 + row * 0.24 + col * 0.1,
    ip: b.ip,
    mac: '—',
    role: b.where,
    zone: 'internet',
  };
}

function botsBlockedByRules(ctx: SimContext): number {
  return BOTS.filter((b) => ctx.blocks({ srcIp: b.ip, dstPort: 443, transport: 'TCP' }) || ctx.blocks({ srcIp: b.ip, dstPort: 80, transport: 'UDP' })).length;
}

function floodPacket(ctx: SimContext, bot: (typeof BOTS)[number]): PacketTemplate {
  const amp = Math.random() < 0.5;
  const scrub = ctx.has('scrubbing');
  const sig = ctx.has('signature');
  const rate = ctx.has('rate-limit');
  let blockAt: string | undefined;
  let blockReason: string | undefined;
  if (scrub) {
    blockAt = 'scrub';
    blockReason = 'Scrubbing center: flood traffic absorbed across anycast PoPs and discarded; clean traffic forwarded';
  } else if (sig && amp) {
    blockAt = 'gw';
    blockReason = 'Signature filter: unsolicited DNS ANY response from :53 (amplification) — dropped';
  } else if (sig && !amp && Math.random() < 0.5) {
    blockAt = 'gw';
    blockReason = 'Signature filter: User-Agent "Mozilla/4.0 (compatible; BotX)" matched — dropped';
  } else if (rate && Math.random() < 0.55) {
    blockAt = 'gw';
    blockReason = `Rate limit: ${bot.ip} exceeded 50 req/s`;
  }
  const f = amp
    ? fields({
        srcIp: bot.ip,
        dstIp: WEB,
        protocol: 'DNS (amplified)',
        transport: 'UDP',
        srcPort: 53,
        dstPort: ephemeral(),
        size: 3900,
        ttl: 51,
        payload: 'DNS response type ANY for isc.org: 3,900 bytes\n(the victim never asked for this)',
        info: 'Unsolicited DNS ANY response 3900 bytes',
      })
    : fields({
        srcIp: bot.ip,
        dstIp: WEB,
        protocol: 'HTTP',
        transport: 'TCP',
        srcPort: ephemeral(),
        dstPort: 443,
        flags: 'PSH, ACK',
        size: 380,
        payload: 'GET /?q=' + Math.floor(Math.random() * 1e6) + ' HTTP/1.1\nHost: shop.local\nUser-Agent: Mozilla/4.0 (compatible; BotX)',
        info: 'GET /?q=random (HTTP flood)',
      });
  return tpl({
    kind: 'malicious',
    legit: false,
    tags: ['ddos', amp ? 'amplification' : 'http-flood'],
    blockAt,
    blockReason,
    fields: f,
    explain: amp
      ? 'A reflection/amplification packet: bots sent tiny DNS queries with your IP forged as the source, and open resolvers replied with huge answers to you. 60 bytes in, 3,900 bytes out.'
      : 'An application-layer flood: bots request random URLs to bypass caches and burn server CPU and bandwidth.',
    simple: amp
      ? 'The bots tricked other servers into sending giant junk letters to your mailbox.'
      : 'Thousands of fake shoppers crowd the store asking silly questions so real shoppers can\'t get in.',
    danger: 'Part of a distributed flood from many unrelated IPs. Blocking one source barely helps.',
  });
}

function userPacket(ctx: SimContext, u: (typeof USERS)[number]): PacketTemplate {
  const saturated = bw(ctx) >= 100;
  const geo = ctx.has('geo-block') && u.id === 'u2';
  return tpl({
    kind: 'encrypted',
    legit: true,
    legitDesc: `${u.label} shopping`,
    blockAt: geo ? 'gw' : saturated && !ctx.has('scrubbing') ? 'gw' : undefined,
    blockReason: geo ? 'Geo-block: traveling customer\'s country is blocked' : 'Uplink saturated: packet lost in the flood',
    dropImpact: { health: 1.2 },
    fields: fields({
      srcIp: u.ip,
      dstIp: WEB,
      protocol: 'TLS 1.3',
      transport: 'TCP',
      srcPort: ephemeral(),
      dstPort: 443,
      flags: 'PSH, ACK',
      size: 560,
      payload: cipher(24),
      info: 'Application Data (checkout)',
    }),
    explain: 'A real customer\'s HTTPS request. During a volumetric attack, it competes for the same saturated uplink as the junk.',
    simple: 'A real shopper trying to buy something.',
  });
}

export const mission6: MissionConfig = {
  id: 6,
  title: 'DDoS & Botnet Flood',
  subtitle: 'You can\'t block an army one soldier at a time.',
  osi: { layers: 'L3 / L4 / L7', label: 'Volumetric & application-layer floods' },
  icon: 'waves',
  briefing: {
    normal:
      'Your site sits behind an internet uplink with fixed capacity (say 1 Gbps). Real users share that pipe. As long as total traffic stays below capacity, everyone gets served.',
    analogy: 'Your internet link is a highway on-ramp: fine at rush hour, jammed if ten thousand fake cars show up at once.',
    exploit:
      'A Distributed Denial of Service uses a botnet: thousands of hijacked devices (cameras, routers, VMs) sending traffic simultaneously. Some use amplification (small spoofed requests produce huge replies aimed at you). Because sources are many and constantly changing, blocking one IP does nothing.',
    simpleNormal: 'Your website\'s internet connection is like a road with a fixed number of lanes.',
    simpleExploit: 'An army of hacked gadgets all drive onto the road at once, so real visitors are stuck in traffic.',
    stakes: 'DDoS attacks can exceed terabits per second. Mitigation happens upstream and at scale, not one IP at a time.',
  },
  glossaryTerms: ['ddos', 'botnet', 'amplification', 'rate-limiting', 'scrubbing', 'anycast', 'signature', 'bandwidth'],
  topology: {
    nodes: [
      ...BOTS.map(botNode),
      { id: 'u1', label: 'Customer', type: 'client', x: 0.3, y: 0.08, ip: USERS[0].ip, mac: '—', role: 'Real customer at home', zone: 'internet' },
      { id: 'u2', label: 'Traveler', type: 'client', x: 0.3, y: 0.92, ip: USERS[1].ip, mac: '—', role: 'Real customer abroad', zone: 'internet' },
      { id: 'gw', label: 'ISP Edge Gateway', type: 'router', x: 0.5, y: 0.5, ip: '10.0.0.1', mac: '00:1a:2b:3c:4d:01', role: 'Your 1 Gbps internet uplink', zone: 'dmz', firewall: true },
      { id: 'scrub', label: 'Scrubbing / Anycast', type: 'scrubber', x: 0.68, y: 0.16, ip: '192.0.2.250', mac: '—', role: 'Cloud DDoS mitigation network with global anycast capacity', zone: 'internet' },
      { id: 'web', label: 'Web Server', type: 'web', x: 0.9, y: 0.5, ip: WEB, mac: '00:1a:2b:3c:4d:10', role: 'Online shop', zone: 'internal', openPorts: [443] },
    ],
    links: [
      ...BOTS.map((b) => ({ from: b.id, to: 'gw' })),
      { from: 'u1', to: 'gw' },
      { from: 'u2', to: 'gw' },
      { from: 'gw', to: 'web' },
      { from: 'gw', to: 'scrub', style: 'normal' as const },
      { from: 'scrub', to: 'web', style: 'normal' as const },
    ],
  },
  tutorial: [
    step.observe(
      'Normal shopping day',
      'Two real customers browse the online shop through the ISP Edge Gateway. The six bot nodes on the left look like ordinary internet devices… for now.',
      'Two shoppers visit the store. The gadgets on the left look harmless, for now.',
    ),
    step.inspectNormal(
      'Inspect a customer packet',
      'Click a cyan packet from a customer heading to the Web Server.',
      'Click a blue dot from a shopper.',
    ),
    step.readInspector(
      'Normal size, normal rate',
      'A typical request: ~500 bytes, one source, a reasonable pace. The gateway uplink is barely used.',
      'Normal shoppers send small messages at a normal pace.',
    ),
    step.launch(
      'Activate the botnet',
      'Press the button. All six bots start flooding at once. Watch the bandwidth gauge on the gateway.',
      'Press the button. All the hacked gadgets attack at once.',
    ),
    step.inspectAttack(
      'Dissect the flood',
      'Click a red packet. Notice two flavors: huge unsolicited DNS ANY responses (amplification) and HTTP floods with a weird bot User-Agent.',
      'Click a red dot. Some are giant junk letters, some are fake shoppers.',
    ),
    step.inspectNode(
      'gw',
      'Saturated uplink',
      'Click the ISP Edge Gateway. Bandwidth is over 100%, so real customers\' packets are being lost. Look at "Top talkers": six unrelated IPs. Blocking one would remove only a sixth of the problem.',
      'Click the gateway. The road is jammed. The attackers come from six different places, so blocking one doesn\'t help much.',
    ),
    step.ready(
      'Your mission',
      'In defense mode: enable rate limiting, divert traffic through the Scrubbing/Anycast network, and drop known flood signatures, all without geo-blocking real customers. Bring bandwidth back under 80%.',
      'Next: limit how fast anyone can send, send traffic through a giant filter, and drop the obvious junk. Keep real shoppers flowing!',
    ),
  ],
  defenseIntro:
    'ALERT: Uplink at 190%! A botnet is flooding us from many unrelated IPs with amplified DNS and HTTP junk. Customers are timing out. Blocking single IPs won\'t work. Rate-limit, scrub and filter signatures!',
  defenses: [
    {
      id: 'rate-limit',
      label: 'Rate Limiting (50 req/s per source)',
      category: 'firewall',
      kind: 'toggle',
      correct: true,
      description: 'The gateway drops traffic from any source exceeding a sane request rate.',
      simple: 'Nobody can send more than a normal person would.',
    },
    {
      id: 'scrubbing',
      label: 'Divert to Scrubbing / Anycast',
      category: 'network',
      kind: 'toggle',
      correct: true,
      description: 'Announce your prefix through a mitigation provider. Anycast spreads the flood across many data centers that filter it and forward only clean traffic.',
      simple: 'Send all traffic through a giant filter with huge capacity that throws out the junk.',
    },
    {
      id: 'signature',
      label: 'Filter Anomalous Signatures',
      category: 'detection',
      kind: 'toggle',
      correct: true,
      description: 'Drop unsolicited DNS ANY responses from port 53 and requests with the BotX User-Agent.',
      simple: 'Throw out messages that have the attackers\' telltale fingerprint.',
    },
    {
      id: 'geo-block',
      label: 'Geo-Block All Foreign Traffic',
      category: 'firewall',
      kind: 'toggle',
      correct: false,
      description: 'Drop everything from outside your home country.',
      simple: 'Block every visitor from other countries.',
      collateral: {
        text: 'Botnets are global (many bots are in your own country), and your traveling customer just got locked out. Blunt geo-blocks cause collateral damage. Turn it off and filter by behavior instead.',
        healthPerSec: 2,
      },
    },
  ],
  objectives: [
    {
      id: 'inspect',
      text: 'Inspect the gateway\'s top talkers',
      hint1: 'Find out where the traffic is coming from before deciding how to stop it.',
      hint2: 'Click the ISP Edge Gateway node.',
      check: (ctx) => ctx.inspectedNodes.has('gw'),
    },
    {
      id: 'rate',
      text: 'Cap per-source request rates',
      hint1: 'No real shopper sends hundreds of requests per second.',
      hint2: 'Switch on "Rate Limiting (50 req/s per source)".',
      check: (ctx) => ctx.has('rate-limit'),
    },
    {
      id: 'scrub',
      text: 'Absorb the volume upstream',
      hint1: 'Your 1 Gbps pipe is full before traffic even reaches your firewall. The fix must happen upstream, with more capacity than the attacker.',
      hint2: 'Switch on "Divert to Scrubbing / Anycast".',
      check: (ctx) => ctx.has('scrubbing'),
    },
    {
      id: 'sig',
      text: 'Drop known flood signatures',
      hint1: 'Inspect the red packets: what do they have in common?',
      hint2: 'Switch on "Filter Anomalous Signatures".',
      check: (ctx) => ctx.has('signature'),
    },
    {
      id: 'bw',
      text: 'Bring uplink usage below 80%',
      hint1: 'With mitigations active, the gauge should fall quickly.',
      hint2: 'Make sure scrubbing is on and geo-block is off, then wait a moment.',
      check: (ctx) => bw(ctx) < 80,
    },
  ],
  behavior: {
    initState: () => ({ bandwidth: 18 }),
    update(ctx, dt) {
      let attack = 0;
      if (ctx.attackActive) {
        const remaining = (BOTS.length - botsBlockedByRules(ctx)) / BOTS.length;
        attack = 170 * remaining;
        if (ctx.has('rate-limit')) attack *= 0.55;
        if (ctx.has('signature')) attack *= 0.5;
        if (ctx.has('scrubbing')) attack *= 0.12;
      }
      const target = 18 + attack;
      const cur = bw(ctx);
      ctx.state.bandwidth = cur + (target - cur) * Math.min(1, dt * 1.5);
      if (bw(ctx) >= 100) ctx.damage(2.6 * dt, 0);
    },
    streams(ctx) {
      const scrub = ctx.has('scrubbing');
      const out: StreamSpec[] = USERS.map((u) => ({
        id: u.id,
        path: scrub ? [u.id, 'gw', 'scrub', 'web'] : [u.id, 'gw', 'web'],
        rate: 0.6,
        template: () => userPacket(ctx, u),
      }));
      if (ctx.attackActive) {
        for (const b of BOTS) {
          out.push({
            id: 'flood-' + b.id,
            path: scrub ? [b.id, 'gw', 'scrub'] : [b.id, 'gw', 'web'],
            rate: 1.25,
            template: () => floodPacket(ctx, b),
          });
        }
      }
      return out;
    },
    onRuleAdded(ctx, rule) {
      if (rule.action === 'DENY' && BOTS.some((b) => b.ip === rule.srcIp)) {
        const n = botsBlockedByRules(ctx);
        return `That stops ${n} of 6 visible bots. A real botnet has thousands and rotates constantly. Per-IP blocking can't keep up, so use rate limiting, scrubbing and signatures.`;
      }
      if (rule.action === 'DENY' && rule.destPort === '443') return 'Port 443 is how customers reach the shop. This blocks them too.';
      return undefined;
    },
    gauges(ctx) {
      return [{ nodeId: 'gw', label: 'Uplink bandwidth', value: Math.min(1, bw(ctx) / 100) }];
    },
    links(ctx) {
      return ctx.has('scrubbing') ? [{ from: 'gw', to: 'scrub', style: 'tunnel', label: 'BGP diversion' }] : [];
    },
    nodeStatus(ctx, id) {
      if (id === 'gw') return bw(ctx) >= 100 ? 'attacked' : ctx.has('rate-limit') || ctx.has('signature') ? 'protected' : 'healthy';
      if (id === 'web') return bw(ctx) >= 100 ? 'attacked' : 'healthy';
      if (id === 'scrub') return ctx.has('scrubbing') ? 'protected' : 'neutral';
      if (id === 'u2' && ctx.has('geo-block')) return 'offline';
      return undefined;
    },
    nodeDetails(ctx, id) {
      if (id === 'gw') {
        const b = Math.round(bw(ctx));
        return [
          {
            title: 'Uplink (1 Gbps)',
            rows: [
              { key: 'Utilization', value: `${b}%`, flag: b >= 100 ? 'bad' : b > 80 ? 'warn' : 'good' },
              { key: 'Packets/sec', value: ctx.attackActive ? '1.9M' : '3.1K', flag: ctx.attackActive ? 'bad' : undefined },
              { key: 'Mitigations', value: [ctx.has('rate-limit') && 'rate-limit', ctx.has('signature') && 'signatures', ctx.has('scrubbing') && 'scrubbing'].filter(Boolean).join(', ') || 'none' },
            ],
          },
          {
            title: 'Top Talkers',
            rows: ctx.attackActive
              ? BOTS.map((bot) => ({ key: bot.ip, value: `${(Math.random() * 40 + 280).toFixed(0)} Mbps — ${bot.where}`, flag: 'bad' as const }))
              : USERS.map((u) => ({ key: u.ip, value: '2 Mbps — customer' })),
            note: ctx.attackActive ? 'Many unrelated sources, all at once: a distributed attack.' : undefined,
          },
        ];
      }
      const bot = BOTS.find((b) => b.id === id);
      if (bot) {
        return [
          {
            title: 'Bot Profile',
            rows: [
              { key: 'Device', value: bot.where },
              { key: 'Owner aware?', value: 'No: compromised by malware', flag: 'warn' },
              { key: 'Controlled by', value: 'Botnet C2 (unknown)' },
            ],
            note: 'Botnets are built from everyday devices with weak passwords or missing patches.',
          },
        ];
      }
      return [];
    },
  },
  quiz: [
    {
      id: 'q1',
      scenario: 'Traffic spikes to 40x normal from 12,000 different IPs across 90 countries. Blocking the top 20 IPs changes nothing.',
      question: 'Why didn\'t blocking IPs work?',
      options: [
        'The firewall is broken',
        'It\'s a distributed botnet: too many rotating sources for per-IP blocks',
        'The attacker is using IPv6',
        'The server is out of disk space',
      ],
      correctIndex: 1,
      explanation: 'DDoS uses thousands of sources. You need volume-level defenses: upstream scrubbing/anycast, rate limits and signature filtering.',
    },
    {
      id: 'q2',
      scenario: 'Your 1 Gbps uplink is saturated by a 40 Gbps amplification flood before packets even reach your firewall.',
      question: 'Where must the mitigation happen?',
      options: [
        'On the web server',
        'Upstream: a scrubbing/anycast provider with more capacity than the attack',
        'On employee laptops',
        'In the DNS cache',
      ],
      correctIndex: 1,
      explanation: 'If the pipe is full, on-site filtering is too late. Divert to a provider that can absorb and clean the traffic upstream.',
    },
  ],
  summary: {
    redTeam: [
      'Rents or builds a botnet of compromised devices.',
      'Uses amplification (spoofed small requests → huge replies) and HTTP floods.',
      'Overwhelms bandwidth or server resources from thousands of sources.',
    ],
    blueTeam: [
      'Rate-limit per source and per endpoint.',
      'Divert to scrubbing/anycast networks with massive capacity.',
      'Filter by signature and behavior, not geography.',
      'Plan DDoS response with your ISP/provider before you need it.',
    ],
    takeaway: 'Against an army, you need scale and smarts: absorb upstream, filter by behavior, protect real users.',
  },
  parTime: 80,
};
