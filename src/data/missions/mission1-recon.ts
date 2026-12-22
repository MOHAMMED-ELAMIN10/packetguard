import type { MissionConfig, PacketTemplate, SimContext } from '../../types/network';
import { cipher, ephemeral, fields, step, tpl } from './helpers';

const SCANNER = '203.0.113.66';
const WEB = '10.0.0.10';
const USER = '198.51.100.23';
const ADMIN = '10.0.0.50';

const PROBE_PORTS = [21, 22, 23, 25, 80, 443, 3306, 3389, 8080];
const OPEN_PORTS = [21, 22, 80, 443, 3389];
const UNUSED_OPEN = [21, 22, 3389];

const SERVICE: Record<number, string> = {
  21: 'FTP',
  22: 'SSH',
  23: 'Telnet',
  25: 'SMTP',
  80: 'HTTP',
  443: 'HTTPS',
  3306: 'MySQL',
  3389: 'RDP',
  8080: 'HTTP-alt',
};

function portClosedAtEdge(ctx: SimContext, port: number): boolean {
  return ctx.blocks({ srcIp: SCANNER, dstPort: port, transport: 'TCP' });
}

function probe(ctx: SimContext): PacketTemplate {
  const idx = ctx.state.probeIdx ?? 0;
  ctx.state.probeIdx = idx + 1;
  const port = PROBE_PORTS[idx % PROBE_PORTS.length];
  const sport = ephemeral();
  const open = OPEN_PORTS.includes(port);
  const unused = UNUSED_OPEN.includes(port);
  const stealth = ctx.has('stealth');

  const reply: PacketTemplate = open
    ? tpl({
        kind: 'suspicious',
        legit: false,
        tags: ['synack', unused ? 'exposed' : 'public'],
        fields: fields({
          srcIp: WEB,
          dstIp: SCANNER,
          protocol: 'TCP',
          transport: 'TCP',
          srcPort: port,
          dstPort: sport,
          flags: 'SYN, ACK',
          info: `${port} → ${sport} [SYN, ACK] port ${port}/${SERVICE[port]} is OPEN`,
        }),
        explain: `The Web Server answered the probe with SYN-ACK, which means "yes, ${SERVICE[port]} is listening on port ${port}". The scanner now adds this service to its target list.`,
        simple: `The server said "yes, someone's home at door ${port}". The burglar writes that down.`,
        danger: unused
          ? `Port ${port} (${SERVICE[port]}) is not needed by internet users, yet it is reachable. Every exposed service is another way in.`
          : `Port ${port} is meant to be public, so this answer is expected. Public ports should be patched and monitored.`,
        impact: { conf: unused ? 5 : 0.4 },
      })
    : tpl({
        kind: 'suspicious',
        legit: false,
        tags: ['rst'],
        fields: fields({
          srcIp: WEB,
          dstIp: SCANNER,
          protocol: 'TCP',
          transport: 'TCP',
          srcPort: port,
          dstPort: sport,
          flags: 'RST, ACK',
          info: `${port} → ${sport} [RST, ACK] port ${port} closed`,
        }),
        explain: 'A RST (reset) tells the sender the port is closed. Closed is good, but the reply still proves a live host exists at this address.',
        simple: 'The server said "nobody uses this door", but by answering it proved the building exists.',
        impact: { conf: 0.3 },
      });

  return tpl({
    kind: 'malicious',
    legit: false,
    tags: ['probe', 'syn'],
    fields: fields({
      srcIp: SCANNER,
      dstIp: WEB,
      srcMac: '02:00:5e:10:00:66',
      dstMac: '00:1a:2b:3c:4d:01',
      protocol: 'TCP',
      transport: 'TCP',
      srcPort: sport,
      dstPort: port,
      flags: 'SYN',
      size: 44,
      ttl: 52,
      payload: '(empty — a probe carries no data)',
      info: `${sport} → ${port} [SYN] probe of ${SERVICE[port]}`,
    }),
    explain: `A SYN scan probe. The scanner sends the first step of a TCP handshake to port ${port} and never finishes it. It only wants to see how the server answers: SYN-ACK means open, RST means closed, silence means filtered.`,
    simple: `The attacker is knocking on door number ${port} to see if anyone answers. They try every door, one after another.`,
    danger: 'One source hitting many different ports within seconds is the classic fingerprint of a port scan.',
    reply,
    rejectReply: stealth
      ? undefined
      : tpl({
          kind: 'suspicious',
          legit: false,
          tags: ['rst', 'fw-reject'],
          fields: fields({
            srcIp: WEB,
            dstIp: SCANNER,
            protocol: 'TCP',
            transport: 'TCP',
            srcPort: port,
            dstPort: sport,
            flags: 'RST, ACK',
            info: `Firewall REJECT: ${port} → ${sport} [RST, ACK]`,
          }),
          explain: 'The firewall rejected the probe and politely answered with a RST. The port is protected, but the answer still confirms that something is alive here.',
          simple: 'The guard said "go away" out loud, which tells the burglar a guard is there.',
          impact: { conf: 0.4 },
        }),
  });
}

export const mission1: MissionConfig = {
  id: 1,
  title: 'Reconnaissance & Port Scanning',
  subtitle: 'Find the scanner. Close the doors you never use.',
  osi: { layers: 'L3 / L4', label: 'Network & Transport — IP + TCP/UDP' },
  icon: 'radar',
  briefing: {
    normal:
      'Every device has an IP address (which building) and every service listens on a numbered port (which door). A web server listens on port 80 (HTTP) and 443 (HTTPS). A TCP conversation starts with a SYN ("can we talk?"), the server answers SYN-ACK ("yes"), and the client confirms with ACK.',
    analogy: 'An IP address is a street address; ports are the numbered doors of that building, and each door leads to a different shop.',
    exploit:
      'Before attacking, an intruder maps your network. A SYN scan knocks on many ports and watches the replies: SYN-ACK means a service is listening, RST means closed. Forgotten services like FTP or Remote Desktop become the entry points.',
    simpleNormal: 'Computers have addresses, and each program on a computer has its own numbered door. Visitors knock, the door answers, and they start talking.',
    simpleExploit: 'A burglar walks down the street trying every door handle to find one that is unlocked.',
    stakes: 'Reconnaissance is step one of nearly every real breach. Shrinking what a scanner can see shrinks your attack surface.',
  },
  glossaryTerms: ['ip-address', 'port', 'tcp', 'udp', 'packet', 'osi-model', 'three-way-handshake', 'port-scan', 'firewall', 'ids', 'stealth-drop', 'attack-surface'],
  topology: {
    nodes: [
      { id: 'user', label: 'Remote User', type: 'client', x: 0.07, y: 0.2, ip: USER, mac: '02:00:5e:10:00:23', role: 'Customer browsing the shop website', zone: 'internet' },
      { id: 'scanner', label: 'Scanner', type: 'attacker', x: 0.07, y: 0.8, ip: SCANNER, mac: '02:00:5e:10:00:66', role: 'Unknown host on the internet', zone: 'internet' },
      { id: 'fw', label: 'Edge Firewall', type: 'firewall', x: 0.37, y: 0.5, ip: '10.0.0.1', mac: '00:1a:2b:3c:4d:01', role: 'Filters traffic between the internet and your network', zone: 'dmz', firewall: true },
      { id: 'sw', label: 'Core Switch', type: 'switch', x: 0.62, y: 0.5, ip: '10.0.0.2', mac: '00:1a:2b:3c:4d:02', role: 'Connects internal devices', zone: 'internal' },
      { id: 'web', label: 'Web Server', type: 'web', x: 0.9, y: 0.32, ip: WEB, mac: '00:1a:2b:3c:4d:10', role: 'Hosts shop.local', zone: 'internal', openPorts: OPEN_PORTS },
      { id: 'admin', label: 'Admin PC', type: 'workstation', x: 0.9, y: 0.78, ip: ADMIN, mac: '00:1a:2b:3c:4d:50', role: 'IT admin manages the server over SSH from inside', zone: 'internal' },
    ],
    links: [
      { from: 'user', to: 'fw' },
      { from: 'scanner', to: 'fw' },
      { from: 'fw', to: 'sw' },
      { from: 'sw', to: 'web' },
      { from: 'sw', to: 'admin' },
    ],
  },
  tutorial: [
    step.observe(
      'Meet your network',
      'Welcome to the SOC! This is a small company network. The Remote User on the left browses the shop website on the Web Server. Every packet passes the Edge Firewall first. Green dots are plain HTTP, cyan dots are encrypted HTTPS or SSH.',
      'This map is a tiny office. The dots are messages traveling between computers. Green and blue dots are normal, healthy messages.',
    ),
    step.inspectNormal(
      'Freeze a packet',
      'Click any moving green or cyan dot. Time freezes and the Live Packet Inspector opens so you can read the packet header.',
      'Click on one of the moving dots. Everything stops so you can read the message like a postcard.',
    ),
    step.readInspector(
      'Read the header',
      'Source IP and Destination IP say who is talking to whom. The Destination Port says which service: 80 is HTTP, 443 is HTTPS, 22 is SSH. The Flags show the TCP handshake step. Notice the Admin PC uses SSH from inside the network: it never crosses the firewall.',
      'The "from" and "to" addresses are on the top. The port number is like the door number of the program the message is going to.',
    ),
    step.launch(
      'Launch the simulated scan',
      'Now let\'s see an attacker do reconnaissance. Press the button below to launch a simulated SYN scan. I\'ll slow time to 0.5x so you can follow every probe.',
      'Press the button to let a pretend burglar start trying door handles. We\'ll slow it down so you can watch.',
    ),
    step.inspectAttack(
      'Catch a probe',
      'Red dots are SYN probes from 203.0.113.66, each aimed at a different port: 21, 22, 23, 25, 80, 443… Amber dots coming back are the server\'s answers. Click a red or amber packet.',
      'The red dots are the burglar knocking. The orange dots are the server answering. Click one of them.',
    ),
    step.inspectNode(
      'web',
      'Check the open doors',
      'Click the Web Server node. Its inspector lists every listening port. FTP (21), SSH (22) and RDP (3389) answer anyone on the internet, but only 80 and 443 are meant to be public.',
      'Click the Web Server. You\'ll see a list of its doors. Three of them should never be open to strangers.',
    ),
    step.feed(
      'Spot the pattern in the log',
      'The Live Traffic Feed shows every packet like a mini Wireshark. A scan is easy to spot: one source IP, many different destination ports, seconds apart. Red rows are anomalies.',
      'This list is a diary of every message. When one stranger tries lots of different doors very fast, that\'s a scan.',
    ),
    step.ready(
      'Your mission',
      'In the defense mission the scan runs at full speed. Use the Defense Console: add firewall DENY rules for the unused ports, switch the firewall to stealth drop, and turn on IDS scan detection. Keep 80 and 443 open: real customers need them!',
      'Next you\'ll lock the doors nobody should use, tell the guard to stay silent, and switch on the alarm. Don\'t lock the shop\'s front door: customers use it!',
    ),
  ],
  defenseIntro:
    'ALERT: 203.0.113.66 is scanning our edge right now. Every open, unused port it finds leaks information. Close FTP, SSH and RDP at the Edge Firewall, go stealth, and turn on IDS detection. Do not block 80/443!',
  defenses: [
    {
      id: 'ids-scan',
      label: 'IDS: Port-Scan Detection',
      category: 'detection',
      kind: 'toggle',
      correct: true,
      description: 'Intrusion Detection System rule: alert when one source touches more than 5 ports in 10 seconds.',
      simple: 'An alarm that rings when someone tries lots of doors quickly.',
    },
    {
      id: 'stealth',
      label: 'Firewall Stealth Mode (DROP, not REJECT)',
      category: 'firewall',
      kind: 'toggle',
      correct: true,
      description: 'Silently discard blocked packets instead of answering with RST, so scanners can\'t tell a host exists.',
      simple: 'Blocked knocks get no answer at all, so the burglar can\'t tell if anyone lives here.',
    },
    {
      id: 'shutdown-web',
      label: 'Shut Down the Web Server',
      category: 'host',
      kind: 'toggle',
      correct: false,
      description: 'Power off the server so nothing can be scanned.',
      simple: 'Close the whole shop so the burglar has nothing to look at.',
      collateral: {
        text: 'You stopped the scan by stopping the business! Customers can\'t reach the shop at all. Turn this off and close only the ports that shouldn\'t be public.',
        healthPerSec: 5,
      },
    },
  ],
  objectives: [
    {
      id: 'ids',
      text: 'Enable IDS port-scan detection',
      hint1: 'You can\'t defend against what you can\'t see. Which defense raises an alarm on rapid probes?',
      hint2: 'In the Defense Console, switch on "IDS: Port-Scan Detection".',
      check: (ctx) => ctx.has('ids-scan'),
    },
    {
      id: 'ftp',
      text: 'Close FTP (port 21) at the edge',
      hint1: 'FTP is an old file-transfer service nobody outside should reach. Use the firewall rule builder.',
      hint2: 'Add rule: DENY | Src IP * | Dest Port 21 | TCP.',
      check: (ctx) => portClosedAtEdge(ctx, 21),
    },
    {
      id: 'ssh',
      text: 'Close SSH (port 22) to the internet',
      hint1: 'The admin uses SSH from inside the network, and internal traffic never crosses the edge firewall.',
      hint2: 'Add rule: DENY | Src IP * | Dest Port 22 | TCP. The Admin PC keeps working because it\'s internal.',
      check: (ctx) => portClosedAtEdge(ctx, 22),
    },
    {
      id: 'rdp',
      text: 'Close Remote Desktop (port 3389)',
      hint1: 'RDP exposed to the internet is a favorite ransomware entry point.',
      hint2: 'Add rule: DENY | Src IP * | Dest Port 3389 | TCP.',
      check: (ctx) => portClosedAtEdge(ctx, 3389),
    },
    {
      id: 'stealth',
      text: 'Switch the firewall to stealth drop',
      hint1: 'Blocked ports still answer with RST, which confirms the host is alive.',
      hint2: 'Switch on "Firewall Stealth Mode (DROP, not REJECT)".',
      check: (ctx) => ctx.has('stealth'),
    },
  ],
  behavior: {
    initState: () => ({ probeIdx: 0, idsTimer: 0 }),
    update(ctx, dt) {
      if (ctx.attackActive && ctx.has('ids-scan')) {
        ctx.state.idsTimer += dt;
        if (ctx.state.idsTimer > 3) {
          ctx.state.idsTimer = 0;
          ctx.log(SCANNER, WEB, 'IDS', `ALERT Port scan detected: ${SCANNER} probed ${PROBE_PORTS.length} ports in 8s`, 'malicious');
        }
      }
    },
    streams(ctx) {
      const shutdown = ctx.has('shutdown-web');
      const streams = [
        {
          id: 'http',
          path: ['user', 'fw', 'sw', 'web'],
          rate: 0.7,
          template: () =>
            tpl({
              kind: 'normal',
              legit: true,
              legitDesc: 'Remote User loading shop.local over HTTP :80',
              blockAt: shutdown ? 'web' : undefined,
              blockReason: 'Server is powered off',
              dropImpact: { health: 1 },
              fields: fields({
                srcIp: USER,
                dstIp: WEB,
                srcMac: '02:00:5e:10:00:23',
                dstMac: '00:1a:2b:3c:4d:01',
                protocol: 'HTTP',
                transport: 'TCP',
                srcPort: ephemeral(),
                dstPort: 80,
                flags: 'PSH, ACK',
                size: 412,
                payload: 'GET /products HTTP/1.1\nHost: shop.local\nUser-Agent: Mozilla/5.0',
                info: 'GET /products HTTP/1.1',
              }),
              explain: 'A customer\'s browser requesting a page on port 80. This is exactly the traffic the website exists for.',
              simple: 'A shopper asking to see the product page. Totally normal.',
            }),
        },
        {
          id: 'https',
          path: ['user', 'fw', 'sw', 'web'],
          rate: 0.6,
          template: () =>
            tpl({
              kind: 'encrypted',
              legit: true,
              legitDesc: 'Remote User checking out over HTTPS :443',
              blockAt: shutdown ? 'web' : undefined,
              blockReason: 'Server is powered off',
              dropImpact: { health: 1 },
              fields: fields({
                srcIp: USER,
                dstIp: WEB,
                srcMac: '02:00:5e:10:00:23',
                dstMac: '00:1a:2b:3c:4d:01',
                protocol: 'TLS 1.3',
                transport: 'TCP',
                srcPort: ephemeral(),
                dstPort: 443,
                flags: 'PSH, ACK',
                size: 517,
                payload: cipher(24),
                info: 'Application Data (encrypted)',
              }),
              explain: 'HTTPS traffic to port 443. The payload is encrypted with TLS, so only the browser and server can read it.',
              simple: 'A shopper paying for something. The message is scrambled so nobody else can read it.',
            }),
        },
        {
          id: 'ssh-internal',
          path: ['admin', 'sw', 'web'],
          rate: 0.3,
          template: () =>
            tpl({
              kind: 'encrypted',
              legit: true,
              legitDesc: 'Admin PC managing the server over SSH',
              fields: fields({
                srcIp: ADMIN,
                dstIp: WEB,
                srcMac: '00:1a:2b:3c:4d:50',
                dstMac: '00:1a:2b:3c:4d:10',
                protocol: 'SSH-2.0',
                transport: 'TCP',
                srcPort: ephemeral(),
                dstPort: 22,
                flags: 'PSH, ACK',
                size: 120,
                payload: cipher(16),
                info: 'Encrypted SSH session (internal)',
              }),
              explain: 'The admin manages the server with SSH from inside the network. This path never touches the Edge Firewall, so edge rules on port 22 won\'t affect it.',
              simple: 'The IT person working on the server from inside the office.',
            }),
        },
      ];
      if (ctx.attackActive) {
        streams.push({ id: 'scan', path: ['scanner', 'fw', 'sw', 'web'], rate: 1.3, template: () => probe(ctx) });
      }
      return streams;
    },
    onRuleAdded(ctx, rule) {
      if (rule.action === 'DENY' && (rule.destPort === '80' || rule.destPort === '443')) {
        return 'Careful: ports 80 and 443 serve real customers.';
      }
      if (rule.action === 'DENY' && rule.srcIp === SCANNER && rule.destPort === '*') {
        ctx.state.ipOnly = 1;
        return 'Blocking this one IP helps today, but scanners rotate addresses constantly. Closing unused ports protects you from every scanner.';
      }
      return undefined;
    },
    nodeStatus(ctx, id) {
      if (id === 'web') {
        if (ctx.has('shutdown-web')) return 'offline';
        if (!ctx.attackActive) return 'healthy';
        return UNUSED_OPEN.every((p) => portClosedAtEdge(ctx, p)) ? 'protected' : 'attacked';
      }
      if (id === 'fw' && (ctx.rules.length > 0 || ctx.has('stealth'))) return 'protected';
      return undefined;
    },
    nodeDetails(ctx, id) {
      if (id === 'web') {
        return [
          {
            title: 'Listening Ports (as seen from the internet)',
            rows: OPEN_PORTS.map((p) => {
              const closed = portClosedAtEdge(ctx, p);
              const unused = UNUSED_OPEN.includes(p);
              return {
                key: `${p}/tcp ${SERVICE[p]}`,
                value: closed ? 'Filtered at edge' : unused ? 'OPEN — not needed publicly!' : 'OPEN — public service',
                flag: closed ? 'good' : unused ? 'bad' : 'good',
              };
            }),
            note: 'Only 80 (HTTP) and 443 (HTTPS) need to face the internet. SSH is used internally by the Admin PC.',
          },
        ];
      }
      if (id === 'fw') {
        return [
          {
            title: 'Firewall Status',
            rows: [
              { key: 'Mode for blocked packets', value: ctx.has('stealth') ? 'DROP (silent)' : 'REJECT (sends RST)', flag: ctx.has('stealth') ? 'good' : 'warn' },
              { key: 'Rules loaded', value: String(ctx.rules.length) },
              { key: 'IDS scan detection', value: ctx.has('ids-scan') ? 'Enabled' : 'Disabled', flag: ctx.has('ids-scan') ? 'good' : 'warn' },
            ],
          },
        ];
      }
      if (id === 'scanner') {
        return [
          {
            title: 'Threat Intel',
            rows: [
              { key: 'Behavior', value: ctx.attackActive ? 'Sequential SYN probes' : 'Idle', flag: ctx.attackActive ? 'bad' : undefined },
              { key: 'Ports targeted', value: PROBE_PORTS.join(', ') },
              { key: 'Reputation', value: 'Known mass-scanner range' },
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
      scenario: 'Your IDS log shows 198.51.100.77 sending a single SYN to ports 21, 22, 23, 25, 110, 143, 445 and 3389 within four seconds, never completing a handshake.',
      question: 'What is happening?',
      options: [
        'A SYN port scan mapping your open services',
        'A normal user loading a web page',
        'A DNS cache poisoning attack',
        'The server rebooting',
      ],
      correctIndex: 0,
      explanation: 'One source, many ports, half-open handshakes: that\'s reconnaissance with a SYN scan. The attacker reads SYN-ACK vs RST replies to learn what\'s open.',
    },
    {
      id: 'q2',
      scenario: 'Your public web server must serve customers on 80/443. A scan shows RDP (3389) and FTP (21) are also reachable from the internet, though no one uses them remotely.',
      question: 'What is the best defense?',
      options: [
        'Block ports 80 and 443 to stop the scans',
        'Deny 3389 and 21 at the edge firewall with silent DROP, and alert on scans with an IDS',
        'Shut down the web server until the scans stop',
        'Block the single scanner IP and do nothing else',
      ],
      correctIndex: 1,
      explanation: 'Shrink the attack surface: close what isn\'t needed, drop silently so you reveal less, and detect scans. Blocking one IP is whack-a-mole; blocking 80/443 breaks the business.',
    },
  ],
  summary: {
    redTeam: [
      'Sends SYN probes to many ports and reads the replies.',
      'SYN-ACK = open service, RST = closed, silence = filtered.',
      'Builds a target list of forgotten services (FTP, RDP, databases).',
    ],
    blueTeam: [
      'Close every port that does not need to face the internet (least exposure).',
      'Use silent DROP so blocked probes reveal nothing.',
      'Detect rapid multi-port probes with an IDS rule.',
      'Keep required public ports (80/443) open, patched and monitored.',
    ],
    takeaway: 'You can\'t attack what you can\'t see. Reduce the attack surface before the attacker maps it.',
  },
  parTime: 120,
};
