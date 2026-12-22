import type { MissionConfig, PacketTemplate, SimContext, StreamSpec } from '../../types/network';
import { cipher, ephemeral, fields, hex, pick, step, tpl } from './helpers';

const HOSTS: Record<string, { ip: string; label: string; server: boolean }> = {
  wsA: { ip: '10.0.10.11', label: 'Workstation A', server: false },
  wsB: { ip: '10.0.10.12', label: 'Workstation B', server: false },
  wsC: { ip: '10.0.10.13', label: 'Workstation C', server: false },
  file: { ip: '10.0.20.20', label: 'File Server', server: true },
  db: { ip: '10.0.20.30', label: 'Database Server', server: true },
};
const HOST_IDS = Object.keys(HOSTS);
const C2 = '203.0.113.66';
const ROGUE_DHCP = '10.0.10.66';

const infected = (ctx: SimContext, id: string) => (ctx.state['inf_' + id] ?? 0) === 1;
const isolated = (ctx: SimContext, id: string) => infected(ctx, id) && ctx.has('quarantine');
const activeInfected = (ctx: SimContext) => HOST_IDS.filter((id) => infected(ctx, id) && !isolated(ctx, id));
const egressBlocked = (ctx: SimContext) => ctx.blocks({ srcIp: HOSTS.wsA.ip, dstPort: 4444, transport: 'TCP' });

function pathTo(src: string, dst: string): string[] {
  return HOSTS[dst].server ? [src, 'sw', 'ifw', dst] : HOSTS[src].server ? [src, 'ifw', 'sw', dst] : [src, 'sw', dst];
}

function wormPacket(ctx: SimContext, src: string, dst: string): PacketTemplate {
  const toServer = HOSTS[dst].server;
  const crossesSegments = HOSTS[dst].server !== HOSTS[src].server;
  const cred = Math.random() < 0.5;
  let blockAt: string | undefined;
  let blockReason: string | undefined;
  if (ctx.has('ids-sig')) {
    blockAt = 'sw';
    blockReason = cred ? 'IDS signature "Worm.CredReuse.SMB" matched (rapid admin logins across hosts) — dropped' : 'IDS signature "Worm.SMB.Exploit" matched — dropped';
  } else if (ctx.has('vlan') && crossesSegments) {
    blockAt = 'ifw';
    blockReason = 'VLAN segmentation: workstation VLAN 10 may not open SMB to server VLAN 20 — dropped';
  }
  return tpl({
    kind: 'malicious',
    legit: false,
    tags: ['worm', cred ? 'cred-reuse' : 'smb-exploit'],
    effect: 'infect:' + dst,
    blockAt,
    blockReason,
    fields: fields({
      srcIp: HOSTS[src].ip,
      dstIp: HOSTS[dst].ip,
      protocol: 'SMB2',
      transport: 'TCP',
      srcPort: ephemeral(),
      dstPort: 445,
      flags: 'PSH, ACK',
      size: cred ? 310 : 1460,
      payload: cred
        ? 'SMB2 SESSION_SETUP  user=CORP\\it-admin  NTLM hash reused from Workstation A memory\nTREE_CONNECT \\\\' + HOSTS[dst].ip + '\\ADMIN$'
        : 'SMB2 WRITE  \\\\' + HOSTS[dst].ip + '\\IPC$  shellcode stub ' + hex(6) + '… (exploit attempt)',
      info: cred ? `SMB login as it-admin (reused credentials) → ${HOSTS[dst].label}` : `SMB exploit attempt → ${HOSTS[dst].label}`,
    }),
    explain: cred
      ? `The worm stole a cached admin credential from ${HOSTS[src].label} and is reusing it to log in to ${HOSTS[dst].label}. On a flat network, one shared admin password unlocks everything.`
      : `The worm is attacking the SMB file-sharing service (port 445) on ${HOSTS[dst].label}. If it succeeds, it copies itself and starts scanning from there.`,
    simple: cred
      ? 'The bug found a master key on one computer and is trying it on every other door.'
      : 'The bug is trying to break into the next computer to copy itself.',
    danger: toServer ? 'Lateral movement toward a server holding critical data!' : 'Worm propagation between workstations.',
  });
}

export const mission8: MissionConfig = {
  id: 8,
  title: 'Network Worm & Lateral Movement',
  subtitle: 'Capstone: contain an outbreak with defense in depth.',
  osi: { layers: 'L2 – L7', label: 'Multi-layer defense-in-depth' },
  icon: 'bug',
  briefing: {
    normal:
      'Many offices run a "flat" network: every workstation can reach every server on every port. File sharing (SMB, port 445) and shared admin accounts make IT easy, and they make movement easy for an attacker too.',
    analogy: 'A flat network is an office building where one stolen key card opens every door on every floor.',
    exploit:
      'A worm lands on one workstation (phishing, unpatched service). It harvests credentials, scans the subnet, and spreads hop-by-hop via SMB exploits and credential reuse, beaconing to a command-and-control (C2) server to exfiltrate data. A rogue DHCP server can even redirect victims\' traffic.',
    simpleNormal: 'In many offices every computer can talk to every other computer, which is convenient.',
    simpleExploit: 'A digital germ infects one computer, then hops to the next and the next, until it reaches the treasure.',
    stakes: 'Ransomware outbreaks use exactly this pattern. Containment speed and segmentation decide whether you lose one PC or the whole company.',
  },
  glossaryTerms: ['worm', 'lateral-movement', 'segmentation', 'vlan', 'quarantine', 'egress-filtering', 'c2', 'rogue-dhcp', 'dhcp-snooping', 'ids', 'signature', 'defense-in-depth', 'credential-reuse'],
  topology: {
    nodes: [
      { id: 'wsA', label: 'Workstation A', type: 'workstation', x: 0.08, y: 0.16, ip: HOSTS.wsA.ip, mac: '3c:52:82:10:00:11', role: 'Patient zero: opened a malicious attachment', zone: 'lan' },
      { id: 'wsB', label: 'Workstation B', type: 'workstation', x: 0.08, y: 0.5, ip: HOSTS.wsB.ip, mac: '3c:52:82:10:00:12', role: 'Accounting PC', zone: 'lan' },
      { id: 'wsC', label: 'Workstation C', type: 'workstation', x: 0.08, y: 0.84, ip: HOSTS.wsC.ip, mac: '3c:52:82:10:00:13', role: 'Sales PC', zone: 'lan' },
      { id: 'dhcp', label: 'Rogue DHCP', type: 'attacker', x: 0.3, y: 0.9, ip: ROGUE_DHCP, mac: 'de:ad:be:ef:10:66', role: 'Unauthorized DHCP server dropped by the worm', zone: 'lan' },
      { id: 'sw', label: 'Core Switch', type: 'switch', x: 0.36, y: 0.5, ip: '10.0.10.2', mac: '00:1a:2b:3c:10:02', role: 'Connects workstations (VLAN 10)', zone: 'lan' },
      { id: 'ifw', label: 'Internal Firewall', type: 'firewall', x: 0.62, y: 0.5, ip: '10.0.0.1', mac: '00:1a:2b:3c:4d:01', role: 'Routes between workstation and server networks + internet egress', zone: 'internal', firewall: true },
      { id: 'c2', label: 'C2 Server', type: 'c2', x: 0.62, y: 0.1, ip: C2, mac: '—', role: 'Attacker command-and-control on the internet', zone: 'internet' },
      { id: 'file', label: 'File Server', type: 'fileserver', x: 0.9, y: 0.26, ip: HOSTS.file.ip, mac: '00:1a:2b:3c:20:20', role: 'Department shares (VLAN 20)', zone: 'internal', openPorts: [445] },
      { id: 'db', label: 'Database Server', type: 'db', x: 0.9, y: 0.76, ip: HOSTS.db.ip, mac: '00:1a:2b:3c:20:30', role: 'Customer database (VLAN 20): the crown jewels', zone: 'internal', openPorts: [445, 5432] },
    ],
    links: [
      { from: 'wsA', to: 'sw' },
      { from: 'wsB', to: 'sw' },
      { from: 'wsC', to: 'sw' },
      { from: 'dhcp', to: 'sw' },
      { from: 'sw', to: 'ifw' },
      { from: 'ifw', to: 'c2' },
      { from: 'ifw', to: 'file' },
      { from: 'ifw', to: 'db' },
    ],
  },
  tutorial: [
    step.observe(
      'A flat office network',
      'Three workstations reach the File Server and Database through the Core Switch and the Internal Firewall. Today the firewall allows everything internally: a flat network.',
      'Three office computers use a file server and a database. Right now, everything can talk to everything.',
    ),
    step.inspectNormal(
      'Legitimate file sharing',
      'Click a green or cyan packet. You\'ll see normal SMB (port 445) file access and app queries to the database.',
      'Click a green or blue dot to see normal office work.',
    ),
    step.readInspector(
      'Port 445 is needed',
      'Workstation B legitimately opens spreadsheets on the File Server over SMB port 445. Remember this: blocking 445 everywhere would break real work.',
      'Computers use door 445 to share files. Real people need it.',
    ),
    step.launch(
      'Patient zero',
      'Press the button. Workstation A has just opened a malicious attachment. Watch the worm spread hop by hop, the rogue DHCP server appear, and the C2 beacons leave the network.',
      'Press the button. One computer catches a digital germ. Watch it spread.',
    ),
    step.inspectAttack(
      'Inspect the worm',
      'Click a red packet. Some are SMB exploit attempts, others reuse a stolen admin credential. Notice how they target one host after another.',
      'Click a red dot. The germ is trying to break into the next computer.',
    ),
    step.inspectNode(
      'wsA',
      'Examine patient zero',
      'Click Workstation A. Its process list shows the worm, its outbound beacon to the C2 server on port 4444, and the credentials it has stolen.',
      'Click the first infected computer to see what the germ is doing inside it.',
    ),
    step.ready(
      'Capstone mission',
      'Combine everything: quarantine infected hosts, segment workstations from servers with VLANs, add a firewall egress rule that denies the C2 port 4444, deploy the IDS worm signature, and enable DHCP snooping. Don\'t block port 445 everywhere: real file access needs it!',
      'Use everything you\'ve learned: isolate sick computers, build walls between departments, block the germ\'s phone-home line, turn on the germ detector, and stop the fake address-giver.',
    ),
  ],
  defenseIntro:
    'CRITICAL: Worm outbreak on Workstation A. It\'s spreading via SMB and stolen admin credentials, beaconing to 203.0.113.66:4444, and a rogue DHCP server just appeared. Contain it with layered defenses before it reaches the database!',
  defenses: [
    {
      id: 'quarantine',
      label: 'NAC: Quarantine Infected Hosts',
      category: 'response',
      kind: 'toggle',
      correct: true,
      description: 'Network Access Control moves every host flagged as infected into an isolated quarantine VLAN with no network access.',
      simple: 'Put sick computers in a room by themselves.',
    },
    {
      id: 'vlan',
      label: 'Network Segmentation (VLAN 10 / VLAN 20)',
      category: 'network',
      kind: 'toggle',
      correct: true,
      description: 'Split workstations and servers into separate VLANs. The internal firewall only allows approved app flows between them; admin SMB from workstations to servers is denied.',
      simple: 'Build walls between departments with only a few guarded doors.',
    },
    {
      id: 'ids-sig',
      label: 'Deploy IDS Worm Signature',
      category: 'detection',
      kind: 'toggle',
      correct: true,
      description: 'Inline IDS/IPS rule matching the worm\'s SMB exploit pattern and rapid credential-reuse logins; matching packets are dropped.',
      simple: 'A detector that recognizes the germ\'s fingerprint and stops it.',
    },
    {
      id: 'dhcp-snoop',
      label: 'DHCP Snooping',
      category: 'network',
      kind: 'toggle',
      correct: true,
      description: 'The switch only accepts DHCP offers from trusted ports (the real DHCP server), dropping rogue offers.',
      simple: 'Only the official address-giver is allowed to hand out network settings.',
    },
    {
      id: 'shutdown-all',
      label: 'Shut Down the Entire Network',
      category: 'network',
      kind: 'toggle',
      correct: false,
      description: 'Power off every switch and server.',
      simple: 'Turn off everything.',
      collateral: {
        text: 'The whole company is offline: no email, no files, no sales. Mass shutdown is a last resort, not containment. Isolate what\'s infected and segment the rest. Turn this off.',
        healthPerSec: 6,
      },
    },
  ],
  objectives: [
    {
      id: 'quarantine',
      text: 'Isolate infected hosts',
      hint1: 'An infected machine that can still talk keeps spreading the worm.',
      hint2: 'Switch on "NAC: Quarantine Infected Hosts".',
      check: (ctx) => ctx.has('quarantine'),
    },
    {
      id: 'vlan',
      text: 'Segment workstations from servers',
      hint1: 'On a flat network, any workstation can attack the database directly.',
      hint2: 'Switch on "Network Segmentation (VLAN 10 / VLAN 20)".',
      check: (ctx) => ctx.has('vlan'),
    },
    {
      id: 'egress',
      text: 'Block C2 beacons with an egress rule (port 4444)',
      hint1: 'Inspect the beacon packets leaving through the Internal Firewall: what destination port do they use?',
      hint2: 'Add firewall rule: DENY | Src IP * (or 10.0.10.0/24) | Dest Port 4444 | TCP.',
      check: egressBlocked,
    },
    {
      id: 'ids',
      text: 'Deploy the IDS signature to halt propagation',
      hint1: 'The worm\'s SMB packets have a recognizable pattern.',
      hint2: 'Switch on "Deploy IDS Worm Signature".',
      check: (ctx) => ctx.has('ids-sig'),
    },
    {
      id: 'dhcp',
      text: 'Shut down the rogue DHCP server',
      hint1: 'Something on the LAN is handing out a malicious gateway address.',
      hint2: 'Switch on "DHCP Snooping".',
      check: (ctx) => ctx.has('dhcp-snoop'),
    },
  ],
  behavior: {
    initState: () => ({ inf_wsA: 0, inf_wsB: 0, inf_wsC: 0, inf_file: 0, inf_db: 0 }),
    update(ctx, dt) {
      if (!ctx.attackActive) return;
      if (!infected(ctx, 'wsA')) {
        ctx.state.inf_wsA = 1;
        ctx.log(HOSTS.wsA.ip, HOSTS.wsA.ip, 'HOST', 'Malicious attachment executed: worm.exe started on Workstation A', 'malicious');
      }
      const active = activeInfected(ctx);
      const off = ctx.has('shutdown-all');
      if (!off) {
        for (const id of active) {
          ctx.damage(0.16 * dt, 0.15 * dt);
          if (id === 'db') ctx.damage(0, 0.5 * dt);
        }
      }
    },
    onArrive(ctx, pkt) {
      if (pkt.effect && pkt.effect.startsWith('infect:')) {
        const id = pkt.effect.slice(7);
        if (!infected(ctx, id)) {
          ctx.state['inf_' + id] = 1;
          ctx.log(HOSTS[id].ip, HOSTS[id].ip, 'HOST', `${HOSTS[id].label} INFECTED: worm copied and executed`, 'malicious');
          if (ctx.mode !== 'walkthrough') ctx.say(`${HOSTS[id].label} is now infected!`, 'error');
        }
      }
    },
    streams(ctx) {
      const off = ctx.has('shutdown-all');
      const out: StreamSpec[] = [
        {
          id: 'files',
          path: ['wsB', 'sw', 'ifw', 'file'],
          rate: 0.45,
          template: () =>
            tpl({
              kind: 'normal',
              legit: true,
              legitDesc: 'Workstation B opening a spreadsheet on the File Server (SMB 445)',
              blockAt: off ? 'sw' : isolated(ctx, 'wsB') ? 'sw' : undefined,
              blockReason: off ? 'Network is shut down' : 'Host is quarantined',
              dropImpact: { health: off ? 1 : 0.2 },
              fields: fields({
                srcIp: HOSTS.wsB.ip,
                dstIp: HOSTS.file.ip,
                protocol: 'SMB2',
                transport: 'TCP',
                srcPort: ephemeral(),
                dstPort: 445,
                flags: 'PSH, ACK',
                size: 1200,
                payload: 'SMB2 READ  \\\\fileserver\\finance\\Q4-forecast.xlsx  (user: b.ortiz, authenticated via Kerberos)',
                info: 'SMB2 READ Q4-forecast.xlsx',
              }),
              explain: 'Legitimate file access over SMB port 445 with a proper user account. Segmentation rules still allow this approved flow.',
              simple: 'An employee opening a spreadsheet from the shared drive.',
            }),
        },
        {
          id: 'app',
          path: ['wsC', 'sw', 'ifw', 'db'],
          rate: 0.4,
          template: () =>
            tpl({
              kind: 'encrypted',
              legit: true,
              legitDesc: 'Workstation C querying the CRM database',
              blockAt: off ? 'sw' : isolated(ctx, 'wsC') ? 'sw' : undefined,
              blockReason: off ? 'Network is shut down' : 'Host is quarantined',
              dropImpact: { health: off ? 1 : 0.2 },
              fields: fields({
                srcIp: HOSTS.wsC.ip,
                dstIp: HOSTS.db.ip,
                protocol: 'PostgreSQL/TLS',
                transport: 'TCP',
                srcPort: ephemeral(),
                dstPort: 5432,
                flags: 'PSH, ACK',
                size: 380,
                payload: cipher(18),
                info: 'CRM app query (TLS)',
              }),
              explain: 'An approved application flow from the sales PC to the database, encrypted with TLS.',
              simple: 'The sales app looking up a customer.',
            }),
        },
      ];
      if (!ctx.attackActive || off) return out;

      for (const src of activeInfected(ctx)) {
        const targets = HOST_IDS.filter((t) => t !== src && !infected(ctx, t));
        for (const dst of targets) {
          out.push({
            id: `worm-${src}-${dst}`,
            path: pathTo(src, dst),
            rate: 0.05,
            template: () => wormPacket(ctx, src, dst),
          });
        }
        out.push({
          id: 'beacon-' + src,
          path: HOSTS[src].server ? [src, 'ifw', 'c2'] : [src, 'sw', 'ifw', 'c2'],
          rate: 0.35,
          template: () =>
            tpl({
              kind: 'malicious',
              legit: false,
              tags: ['c2-beacon'],
              fields: fields({
                srcIp: HOSTS[src].ip,
                dstIp: C2,
                protocol: 'TCP (custom)',
                transport: 'TCP',
                srcPort: ephemeral(),
                dstPort: 4444,
                flags: 'PSH, ACK',
                size: 900,
                payload: `BEACON id=${src} host=${HOSTS[src].label}\nEXFIL chunk ${Math.floor(Math.random() * 400)}: ${hex(12)}…`,
                info: `C2 beacon + data exfil → ${C2}:4444`,
              }),
              explain: 'The infected host phones home to the attacker\'s command-and-control server on port 4444, receiving instructions and leaking stolen data.',
              simple: 'The germ calls its boss to report and send stolen files.',
              danger: 'Outbound connection to a known-bad IP on a non-standard port: block it with an egress rule.',
              impact: { conf: 0.5 },
            }),
        });
      }

      // The worm's rogue DHCP server answers clients with a malicious gateway.
      out.push({
        id: 'dhcp',
        path: ['dhcp', 'sw', pick(['wsB', 'wsC'])],
        rate: 0.4,
        template: () =>
          tpl({
            kind: 'malicious',
            legit: false,
            tags: ['rogue-dhcp'],
            blockAt: ctx.has('dhcp-snoop') ? 'sw' : undefined,
            blockReason: 'DHCP snooping: DHCPOFFER from untrusted port Gi0/9 — dropped',
            fields: fields({
              srcIp: ROGUE_DHCP,
              dstIp: '255.255.255.255',
              srcMac: 'de:ad:be:ef:10:66',
              dstMac: 'ff:ff:ff:ff:ff:ff',
              protocol: 'DHCP',
              transport: 'UDP',
              srcPort: 67,
              dstPort: 68,
              size: 342,
              payload: `DHCPOFFER  your-ip=10.0.10.${100 + Math.floor(Math.random() * 50)}\nrouter=${ROGUE_DHCP}  dns=${ROGUE_DHCP}  lease=86400`,
              info: `DHCPOFFER router=${ROGUE_DHCP} (rogue)`,
            }),
            explain: 'A rogue DHCP server hands out network settings that make the attacker\'s machine the default gateway and DNS server, which is an easy man-in-the-middle for every new client.',
            simple: 'A fake receptionist gives new visitors wrong directions that lead through the attacker.',
            danger: 'DHCP offer from an unauthorized server, setting a malicious gateway/DNS.',
            impact: { conf: 0.8 },
          }),
      });
      return out;
    },
    onRuleAdded(_ctx, rule) {
      if (rule.action === 'DENY' && rule.destPort === '445') {
        return 'Careful: Workstation B needs SMB 445 for real file access. Segmentation with approved flows is more precise than blocking 445 everywhere.';
      }
      if (rule.action === 'DENY' && rule.destPort === '4444') {
        return 'Egress filtering: infected hosts can no longer phone home or exfiltrate data.';
      }
      return undefined;
    },
    links(ctx) {
      if (!ctx.has('vlan')) return [];
      return [{ from: 'sw', to: 'ifw', style: 'blocked', label: 'VLAN 10 ⟂ VLAN 20 (approved flows only)' }];
    },
    nodeStatus(ctx, id) {
      if (ctx.has('shutdown-all') && id !== 'c2' && id !== 'dhcp') return 'offline';
      if (HOSTS[id]) {
        if (isolated(ctx, id)) return 'isolated';
        if (infected(ctx, id)) return 'infected';
        return ctx.has('vlan') || ctx.has('ids-sig') ? 'protected' : 'healthy';
      }
      if (id === 'dhcp') return ctx.attackActive ? (ctx.has('dhcp-snoop') ? 'isolated' : 'attacked') : 'neutral';
      if (id === 'sw') return ctx.has('dhcp-snoop') || ctx.has('ids-sig') ? 'protected' : 'healthy';
      if (id === 'ifw') return ctx.has('vlan') || egressBlocked(ctx) ? 'protected' : 'healthy';
      if (id === 'c2') return ctx.attackActive ? (egressBlocked(ctx) ? 'isolated' : 'attacked') : 'neutral';
      return undefined;
    },
    nodeDetails(ctx, id) {
      const h = HOSTS[id];
      if (h) {
        const inf = infected(ctx, id);
        const rows = [
          { key: 'Infection', value: inf ? (isolated(ctx, id) ? 'Infected, QUARANTINED' : 'INFECTED, spreading') : 'Clean', flag: inf ? (isolated(ctx, id) ? ('warn' as const) : ('bad' as const)) : ('good' as const) },
          { key: 'VLAN', value: isolated(ctx, id) ? 'Quarantine (999)' : h.server ? 'Servers (20)' : 'Workstations (10)' },
        ];
        if (inf) {
          rows.push({ key: 'Suspicious process', value: 'worm.exe (PID 4412)', flag: 'bad' });
          rows.push({ key: 'Outbound', value: `${C2}:4444 (C2 beacon)`, flag: egressBlocked(ctx) ? 'warn' : 'bad' });
          rows.push({ key: 'Stolen creds', value: 'CORP\\it-admin (NTLM hash)', flag: 'bad' });
        }
        return [
          {
            title: `${h.label} — Endpoint Telemetry`,
            rows,
            note: inf && !isolated(ctx, id) ? 'This host is actively scanning 10.0.0.0/16 on port 445.' : undefined,
          },
        ];
      }
      if (id === 'ifw') {
        return [
          {
            title: 'Internal Firewall Policy',
            rows: [
              { key: 'Workstations → Servers', value: ctx.has('vlan') ? 'Approved apps only (file share via user auth, CRM)' : 'ANY → ANY (flat!)', flag: ctx.has('vlan') ? 'good' : 'bad' },
              { key: 'Egress to internet :4444', value: egressBlocked(ctx) ? 'DENIED' : 'Allowed', flag: egressBlocked(ctx) ? 'good' : 'bad' },
              { key: 'Custom rules', value: String(ctx.rules.length) },
            ],
          },
        ];
      }
      if (id === 'sw') {
        return [
          {
            title: 'Switch Security',
            rows: [
              { key: 'DHCP snooping', value: ctx.has('dhcp-snoop') ? 'ON (trusted port: uplink only)' : 'OFF', flag: ctx.has('dhcp-snoop') ? 'good' : 'bad' },
              { key: 'Inline IDS', value: ctx.has('ids-sig') ? 'Worm.SMB.* signatures active' : 'No worm signature', flag: ctx.has('ids-sig') ? 'good' : 'warn' },
              { key: 'Infected hosts', value: HOST_IDS.filter((x) => infected(ctx, x)).map((x) => HOSTS[x].label).join(', ') || 'none' },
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
      scenario: 'One infected laptop is connecting to every host on 10.0.0.0/16 over port 445, logging in with the same domain admin account, and opening outbound connections to 198.51.100.200:8443.',
      question: 'Which response best contains this?',
      options: [
        'Reboot the laptop and hope',
        'Quarantine the host, segment the network, block the C2 destination on egress and deploy an IDS signature',
        'Block port 445 for the entire company permanently',
        'Change the desktop wallpaper policy',
      ],
      correctIndex: 1,
      explanation: 'Worm containment is layered: isolate, segment, cut C2, detect. Blanket-blocking 445 breaks legitimate file sharing.',
    },
    {
      id: 'q2',
      scenario: 'New laptops on the LAN are receiving a default gateway of 10.0.10.66, but your real router is 10.0.10.1.',
      question: 'What is happening and what stops it?',
      options: [
        'Normal DHCP load balancing; do nothing',
        'A rogue DHCP server; enable DHCP snooping so only trusted ports can send offers',
        'An expired TLS certificate; renew it',
        'A SYN flood; enable SYN cookies',
      ],
      correctIndex: 1,
      explanation: 'An unauthorized DHCP server is setting a malicious gateway. DHCP snooping drops offers from untrusted switch ports.',
    },
  ],
  summary: {
    redTeam: [
      'Gains a foothold on one workstation and harvests credentials.',
      'Moves laterally with SMB exploits and credential reuse on a flat network.',
      'Beacons to C2 for commands and exfiltration; drops a rogue DHCP server.',
    ],
    blueTeam: [
      'Quarantine infected hosts quickly (NAC / EDR isolation).',
      'Segment networks (VLANs + internal firewall with approved flows).',
      'Egress filtering to cut command-and-control.',
      'IDS/IPS signatures to stop propagation; DHCP snooping on switches.',
      'Unique admin credentials and least privilege to stop credential reuse.',
    ],
    takeaway: 'No single control stops a determined attacker. Layers do: defense in depth.',
  },
  parTime: 120,
};
