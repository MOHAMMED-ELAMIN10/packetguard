import type { MissionConfig, PacketTemplate, SimContext, StreamSpec } from '../../types/network';
import { cipher, ephemeral, fields, step, tpl } from './helpers';

const WS_IP = '10.0.0.20';
const WS_MAC = '3c:52:82:aa:10:20';
const GW_IP = '10.0.0.1';
const GW_MAC = '00:1a:2b:3c:4d:01';
const ROGUE_IP = '10.0.0.66';
const ROGUE_MAC = 'de:ad:be:ef:00:66';
const APP_IP = '10.0.1.10';

function poisoned(ctx: SimContext): boolean {
  return ctx.attackActive && (ctx.state.poisoned ?? 0) === 1;
}

function appTraffic(ctx: SimContext): PacketTemplate {
  const mitm = poisoned(ctx);
  const tls = ctx.has('tls');
  const base = tls
    ? fields({
        srcIp: WS_IP,
        dstIp: APP_IP,
        srcMac: WS_MAC,
        dstMac: mitm ? ROGUE_MAC : GW_MAC,
        protocol: 'TLS 1.3',
        transport: 'TCP',
        srcPort: ephemeral(),
        dstPort: 443,
        flags: 'PSH, ACK',
        size: 540,
        payload: cipher(28),
        info: 'Application Data (encrypted)',
      })
    : fields({
        srcIp: WS_IP,
        dstIp: APP_IP,
        srcMac: WS_MAC,
        dstMac: mitm ? ROGUE_MAC : GW_MAC,
        protocol: 'HTTP',
        transport: 'TCP',
        srcPort: ephemeral(),
        dstPort: 80,
        flags: 'PSH, ACK',
        size: 402,
        payload: 'POST /timesheet HTTP/1.1\nHost: intranet.local\nCookie: sid=8c1f02ab\n\nemployee=jlee&hours=40&manager_pin=4471',
        info: 'POST /timesheet',
      });
  if (mitm) {
    return tpl({
      kind: tls ? 'encrypted' : 'suspicious',
      legit: true,
      legitDesc: 'Workstation submitting a timesheet to the intranet app',
      tags: ['intercepted'],
      fields: { ...base, info: `${base.info} — via ${ROGUE_MAC}!` },
      explain: tls
        ? 'Still detouring through the rogue host, but TLS keeps the content confidential and lets the client detect tampering. Fix the ARP poisoning to restore the direct path.'
        : `Look at Dst MAC: ${ROGUE_MAC}. The workstation thinks that MAC belongs to the gateway, so it hands every frame to the attacker, who reads it and forwards it on.`,
      simple: tls
        ? 'The message still takes a detour past the bad guy, but it\'s in a locked box.'
        : 'The computer was tricked into handing its mail to the wrong person, who reads it before passing it on.',
      danger: tls ? 'Path still hijacked (latency, potential downgrade attempts).' : 'Man-in-the-middle: the rogue host can read and modify this request.',
      impact: { conf: tls ? 0 : 3.5, health: 0.4 },
    });
  }
  return tpl({
    kind: tls ? 'encrypted' : 'normal',
    legit: true,
    legitDesc: 'Workstation submitting a timesheet to the intranet app',
    fields: base,
    explain: `Normal frame: the workstation looked up the gateway ${GW_IP} in its ARP cache, found ${GW_MAC}, and sent the frame there. The router then forwards it to the app subnet.`,
    simple: 'The computer knows the router\'s real hardware name and hands it the message directly.',
  });
}

function arpReply(target: 'ws' | 'gw', ctx: SimContext): PacketTemplate {
  const toWs = target === 'ws';
  const dai = ctx.has('dai');
  return tpl({
    kind: 'malicious',
    legit: false,
    tags: ['arp-spoof'],
    blockAt: dai ? 'sw' : undefined,
    blockReason: 'Dynamic ARP Inspection: reply does not match the DHCP snooping binding table',
    fields: fields({
      srcIp: toWs ? GW_IP : WS_IP,
      dstIp: toWs ? WS_IP : GW_IP,
      srcMac: ROGUE_MAC,
      dstMac: toWs ? WS_MAC : GW_MAC,
      protocol: 'ARP',
      transport: 'L2',
      flags: 'opcode=2 (reply), unsolicited',
      size: 42,
      ttl: 0,
      payload: toWs ? `${GW_IP} is-at ${ROGUE_MAC}` : `${WS_IP} is-at ${ROGUE_MAC}`,
      info: toWs ? `Gratuitous ARP: ${GW_IP} is-at ${ROGUE_MAC}` : `Gratuitous ARP: ${WS_IP} is-at ${ROGUE_MAC}`,
    }),
    explain: toWs
      ? `A forged ARP reply. Nobody asked, but it claims the gateway (${GW_IP}) lives at the attacker's MAC. ARP has no authentication, so the workstation simply believes it and updates its cache.`
      : `The other half of the trick: it tells the router that the workstation (${WS_IP}) lives at the attacker's MAC, so replies also flow through the attacker.`,
    simple: toWs
      ? 'A liar shouts "I\'m the router!" and the computer believes it, because nobody checks IDs.'
      : 'The liar also tells the router "I\'m that computer!" so both directions go through them.',
    danger: 'Unsolicited ARP reply claiming another host\'s IP. Duplicate MAC in the ARP table is the giveaway.',
  });
}

export const mission3: MissionConfig = {
  id: 3,
  title: 'ARP Spoofing & Man-in-the-Middle',
  subtitle: 'When a liar on the LAN claims to be your router.',
  osi: { layers: 'L2', label: 'Data Link — ARP & MAC addresses' },
  icon: 'shuffle',
  briefing: {
    normal:
      'Inside a LAN, frames are delivered by MAC address, not IP. When a PC wants to reach its gateway 10.0.0.1, it broadcasts an ARP request ("who has 10.0.0.1?") and the router replies with its MAC. The PC stores that IP→MAC pair in its ARP cache.',
    analogy: 'ARP is like shouting "Who is Sam?" in an office and trusting whoever stands up, with no ID check.',
    exploit:
      'ARP has no authentication, and hosts accept replies they never asked for. An attacker sends forged ARP replies saying "10.0.0.1 is at MY MAC". Traffic now flows through the attacker, who can read or alter it before forwarding it: a man-in-the-middle.',
    simpleNormal: 'Computers on the same network learn each other\'s "hardware names" by asking out loud and trusting the answer.',
    simpleExploit: 'A liar answers "That\'s me!" so every message gets handed to them first.',
    stakes: 'MITM lets an attacker steal sessions and alter data while everything appears to work normally.',
  },
  glossaryTerms: ['arp', 'mac-address', 'arp-spoofing', 'mitm', 'dai', 'static-arp', 'dhcp-snooping', 'switch'],
  topology: {
    nodes: [
      { id: 'ws', label: 'Workstation', type: 'workstation', x: 0.1, y: 0.3, ip: WS_IP, mac: WS_MAC, role: 'Employee PC submitting timesheets', zone: 'lan' },
      { id: 'printer', label: 'Printer', type: 'client', x: 0.1, y: 0.75, ip: '10.0.0.30', mac: '00:80:77:30:00:30', role: 'Network printer', zone: 'lan' },
      { id: 'sw', label: 'Access Switch', type: 'switch', x: 0.4, y: 0.5, ip: '10.0.0.2', mac: '00:1a:2b:3c:4d:02', role: 'Layer-2 switch for the office floor', zone: 'lan' },
      { id: 'rogue', label: 'Rogue Host', type: 'attacker', x: 0.4, y: 0.88, ip: ROGUE_IP, mac: ROGUE_MAC, role: 'Unknown device plugged into a wall port', zone: 'lan' },
      { id: 'gw', label: 'Default Gateway', type: 'router', x: 0.66, y: 0.5, ip: GW_IP, mac: GW_MAC, role: 'Router between the office LAN and the server subnet', zone: 'lan' },
      { id: 'app', label: 'Intranet App', type: 'web', x: 0.91, y: 0.5, ip: APP_IP, mac: '00:1a:2b:3c:4d:a0', role: 'Timesheet & HR application', zone: 'internal', openPorts: [80, 443] },
    ],
    links: [
      { from: 'ws', to: 'sw' },
      { from: 'printer', to: 'sw' },
      { from: 'rogue', to: 'sw' },
      { from: 'sw', to: 'gw' },
      { from: 'gw', to: 'app' },
    ],
  },
  tutorial: [
    step.observe(
      'The office LAN',
      'The Workstation sends timesheets to the Intranet App. To leave the LAN, frames go Workstation → Switch → Default Gateway → App. The switch delivers frames by MAC address.',
      'This computer sends forms to a company app. Messages go through a switch (like a mail room) and the router (the exit door).',
    ),
    step.inspectNormal(
      'Check the MAC addresses',
      'Click a green packet leaving the Workstation. Look at the Destination MAC.',
      'Click a green dot and look at the "to" hardware name.',
    ),
    step.readInspector(
      'Dst IP vs Dst MAC',
      `The Dest IP is the app (${APP_IP}), but the Dest MAC is the gateway (${GW_MAC}). IP says the final destination; MAC says the next hop on this LAN. The PC got that MAC from its ARP cache.`,
      'The address on the letter is the app, but the computer hands it to the router first. It remembers the router\'s hardware name in a little phone book.',
    ),
    step.launch(
      'Start the ARP poisoning',
      'Press the button. The Rogue Host will start broadcasting forged ARP replies. Watch the path bend through the attacker.',
      'Press the button. The liar starts shouting "I\'m the router!".',
    ),
    step.inspectAttack(
      'Inspect the forged reply',
      'Red dots are forged ARP replies: "10.0.0.1 is-at de:ad:be:ef:00:66". Nobody asked for them. Click one. Then watch the amber packets detour through the Rogue Host.',
      'Click a red dot. It\'s the lie that tricks the computer.',
    ),
    step.inspectNode(
      'ws',
      'Open the poisoned ARP table',
      'Click the Workstation to open its ARP cache. Two different IPs (the gateway and the rogue) now map to the same MAC: de:ad:be:ef:00:66. A duplicate MAC is the smoking gun of ARP spoofing.',
      'Click the computer. Its phone book now lists the liar\'s hardware name for the router. Two entries share one name: that\'s the clue.',
    ),
    step.ready(
      'Your mission',
      'In defense mode: confirm the duplicate MAC in the ARP table, enable Dynamic ARP Inspection on the switch, lock a static ARP entry for the gateway, and enforce TLS so intercepted data stays unreadable.',
      'Next: find the clue in the phone book, make the switch check IDs, write the router\'s real name in pen, and lock the messages in boxes.',
    ),
  ],
  defenseIntro:
    'ALERT: Gratuitous ARP replies are poisoning the office LAN. Traffic to the gateway is being routed through 10.0.0.66. Confirm it in the Workstation\'s ARP table, then enable DAI, pin the gateway with a static ARP entry, and enforce TLS.',
  defenses: [
    {
      id: 'dai',
      label: 'Dynamic ARP Inspection (DAI)',
      category: 'network',
      kind: 'toggle',
      correct: true,
      description: 'The switch validates every ARP packet against the DHCP snooping binding table and drops replies whose IP/MAC pair doesn\'t match.',
      simple: 'The mail room checks IDs before passing on any "I am…" announcement.',
    },
    {
      id: 'static-arp',
      label: 'Static ARP Entry for Gateway',
      category: 'host',
      kind: 'toggle',
      correct: true,
      description: `Pin ${GW_IP} → ${GW_MAC} on the workstation so unsolicited replies can\'t overwrite it.`,
      simple: 'Write the router\'s real hardware name in the phone book in permanent ink.',
    },
    {
      id: 'tls',
      label: 'Enforce TLS on Intranet App',
      category: 'crypto',
      kind: 'toggle',
      correct: true,
      description: 'Encrypt and authenticate sessions so a man-in-the-middle can\'t read or silently alter them.',
      simple: 'Lock messages in boxes so even a middleman can\'t read them.',
    },
    {
      id: 'reboot-switch',
      label: 'Reboot the Access Switch',
      category: 'network',
      kind: 'action',
      correct: false,
      description: 'Power-cycle the switch to clear its tables.',
      simple: 'Turn the mail room off and on again.',
      collateral: {
        text: 'Everyone on the floor lost connectivity during the reboot, and the attacker re-poisoned the ARP caches seconds later. ARP caches live on the hosts, and the attacker keeps lying. Validate ARP (DAI) instead.',
        oneTimeHealth: 15,
      },
    },
  ],
  objectives: [
    {
      id: 'evidence',
      text: 'Find the evidence: inspect the Workstation\'s ARP table',
      hint1: 'Nodes have live tables. Which device\'s cache was poisoned?',
      hint2: 'Click the Workstation node on the map and look for the duplicate MAC de:ad:be:ef:00:66.',
      check: (ctx) => ctx.inspectedNodes.has('ws'),
    },
    {
      id: 'dai',
      text: 'Stop forged ARP replies at the switch',
      hint1: 'The switch sees every ARP packet. It can check them against known IP/MAC bindings.',
      hint2: 'Switch on "Dynamic ARP Inspection (DAI)".',
      check: (ctx) => ctx.has('dai'),
    },
    {
      id: 'static',
      text: 'Pin the gateway\'s real MAC on the workstation',
      hint1: 'Critical entries like the default gateway can be locked so they never change.',
      hint2: 'Switch on "Static ARP Entry for Gateway".',
      check: (ctx) => ctx.has('static-arp'),
    },
    {
      id: 'tls',
      text: 'Make intercepted traffic useless with TLS',
      hint1: 'Defense in depth: even if a MITM happens again, what keeps the data safe?',
      hint2: 'Switch on "Enforce TLS on Intranet App".',
      check: (ctx) => ctx.has('tls'),
    },
  ],
  behavior: {
    initState: () => ({ poisoned: 0, arpTimer: 0 }),
    update(ctx, dt) {
      if (!ctx.attackActive) {
        ctx.state.poisoned = 0;
        ctx.state.arpTimer = 0;
        return;
      }
      if (ctx.has('dai') || ctx.has('static-arp')) {
        if (ctx.state.poisoned === 1) {
          ctx.state.poisoned = 0;
          ctx.log(WS_IP, GW_IP, 'ARP', `ARP cache restored: ${GW_IP} is-at ${GW_MAC}`, 'neutralized');
        }
        return;
      }
      ctx.state.arpTimer += dt;
      if (ctx.state.arpTimer > 1.5 && ctx.state.poisoned === 0) {
        ctx.state.poisoned = 1;
      }
    },
    streams(ctx) {
      const out: StreamSpec[] = [
        { id: 'app', path: poisoned(ctx) ? ['ws', 'sw', 'rogue', 'sw', 'gw', 'app'] : ['ws', 'sw', 'gw', 'app'], rate: 0.9, template: () => appTraffic(ctx) },
        {
          id: 'print',
          path: ['ws', 'sw', 'printer'],
          rate: 0.25,
          template: () =>
            tpl({
              kind: 'normal',
              legit: true,
              legitDesc: 'print job',
              fields: fields({
                srcIp: WS_IP,
                dstIp: '10.0.0.30',
                srcMac: WS_MAC,
                dstMac: '00:80:77:30:00:30',
                protocol: 'IPP',
                transport: 'TCP',
                srcPort: ephemeral(),
                dstPort: 631,
                flags: 'PSH, ACK',
                size: 900,
                payload: 'Print-Job: timesheet.pdf (1 page)',
                info: 'IPP Print-Job',
              }),
              explain: 'Local traffic to a printer on the same LAN. It doesn\'t need the gateway at all.',
              simple: 'Sending a page to the office printer.',
            }),
        },
      ];
      if (ctx.attackActive) {
        out.push({ id: 'arp-ws', path: ['rogue', 'sw', 'ws'], rate: 0.6, template: () => arpReply('ws', ctx) });
        out.push({ id: 'arp-gw', path: ['rogue', 'sw', 'gw'], rate: 0.45, template: () => arpReply('gw', ctx) });
      }
      return out;
    },
    links(ctx) {
      if (!poisoned(ctx)) return [];
      return [
        { from: 'ws', to: 'rogue', style: 'hijack', label: 'traffic diverted' },
        { from: 'rogue', to: 'gw', style: 'hijack', label: 'forwarded' },
      ];
    },
    nodeStatus(ctx, id) {
      const p = poisoned(ctx);
      if (id === 'ws') return p ? 'attacked' : ctx.has('static-arp') ? 'protected' : 'healthy';
      if (id === 'gw') return p ? 'attacked' : 'healthy';
      if (id === 'sw') return ctx.has('dai') ? 'protected' : ctx.attackActive ? 'attacked' : 'healthy';
      if (id === 'app') return ctx.has('tls') ? 'protected' : 'healthy';
      return undefined;
    },
    nodeDetails(ctx, id) {
      const p = poisoned(ctx);
      if (id === 'ws') {
        return [
          {
            title: 'ARP Cache (arp -a)',
            rows: [
              { key: `${GW_IP} (gateway)`, value: `${p ? ROGUE_MAC : GW_MAC}  ${ctx.has('static-arp') ? 'static' : 'dynamic'}`, flag: p ? 'bad' : ctx.has('static-arp') ? 'good' : undefined },
              { key: `${ROGUE_IP}`, value: `${ROGUE_MAC}  dynamic`, flag: p ? 'bad' : undefined },
              { key: '10.0.0.30 (printer)', value: '00:80:77:30:00:30  dynamic' },
            ],
            note: p
              ? `DUPLICATE MAC: ${ROGUE_MAC} is claimed by both ${GW_IP} and ${ROGUE_IP}. This cache is poisoned.`
              : 'Every IP maps to a unique MAC. Cache looks healthy.',
          },
        ];
      }
      if (id === 'sw') {
        return [
          {
            title: 'Switch Security',
            rows: [
              { key: 'Dynamic ARP Inspection', value: ctx.has('dai') ? 'Enabled (VLAN 10)' : 'Disabled', flag: ctx.has('dai') ? 'good' : 'warn' },
              { key: 'DHCP snooping bindings', value: `${WS_IP}↔${WS_MAC}, ${GW_IP}↔${GW_MAC}` },
              { key: 'Port Gi0/7 (Rogue Host)', value: ctx.attackActive ? 'High ARP reply rate' : 'Quiet', flag: ctx.attackActive ? 'bad' : undefined },
            ],
          },
        ];
      }
      if (id === 'gw') {
        return [
          {
            title: 'Router ARP Cache',
            rows: [
              { key: `${WS_IP} (workstation)`, value: p ? ROGUE_MAC : WS_MAC, flag: p ? 'bad' : undefined },
              { key: '10.0.0.30 (printer)', value: '00:80:77:30:00:30' },
            ],
          },
        ];
      }
      return [];
    },
  },
  quiz: [
    {
      id: 'q1',
      scenario: 'On a user\'s PC, "arp -a" shows 10.0.0.1 → 9c:b6:d0:11:22:33 and 10.0.0.77 → 9c:b6:d0:11:22:33. The user says websites feel slightly slower.',
      question: 'What is the most likely explanation?',
      options: [
        'Normal behavior: routers often share MACs with PCs',
        'ARP spoofing: 10.0.0.77 is impersonating the gateway to sit in the middle of traffic',
        'A DNS outage',
        'The PC\'s firewall is blocking port 443',
      ],
      correctIndex: 1,
      explanation: 'Two IPs sharing one MAC, with one of them being the gateway, is the classic sign of ARP poisoning. The extra hop adds latency.',
    },
    {
      id: 'q2',
      scenario: 'You manage a managed switch with DHCP snooping already enabled. You want the switch itself to stop forged ARP replies for all hosts.',
      question: 'Which feature do you enable?',
      options: ['Dynamic ARP Inspection (DAI)', 'Port forwarding', 'A bigger MAC address table', 'Disabling ICMP'],
      correctIndex: 0,
      explanation: 'DAI checks ARP packets against the DHCP snooping bindings and drops mismatches, protecting every host on the VLAN.',
    },
  ],
  summary: {
    redTeam: [
      'Sends unsolicited ARP replies claiming the gateway\'s IP.',
      'Poisons both victim and router caches to see both directions.',
      'Forwards traffic onward so nothing seems broken, while reading or altering it.',
    ],
    blueTeam: [
      'Spot duplicate MACs in ARP tables.',
      'Enable Dynamic ARP Inspection with DHCP snooping on switches.',
      'Use static ARP entries for critical hosts like the gateway.',
      'Encrypt (TLS) so an interceptor learns nothing.',
    ],
    takeaway: 'Layer 2 trusts everyone by default. Make the switch verify, and encrypt anything that matters.',
  },
  parTime: 90,
};
