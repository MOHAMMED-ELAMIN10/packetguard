import type { MissionConfig, PacketTemplate, SimContext, StreamSpec } from '../../types/network';
import { ephemeral, fields, pick, step, tpl } from './helpers';

const WEB = '10.0.0.10';
const UA = '198.51.100.21';
const UB = '198.51.100.22';
const ATTACK_POOL = ['203.0.113.66', '203.0.113.67', '203.0.113.68', '203.0.113.69'];
const BACKLOG_SLOTS = 128;

const backlog = (ctx: SimContext) => ctx.state.backlog ?? 0;

function legitHandshake(src: string, label: string, ctx: SimContext): PacketTemplate {
  const sport = ephemeral();
  const full = backlog(ctx) >= 95;
  const dropAll = ctx.has('drop-syn');
  return tpl({
    kind: 'normal',
    legit: true,
    legitDesc: `${label} opening a connection`,
    blockAt: dropAll ? 'edge' : full ? 'web' : undefined,
    blockReason: dropAll ? 'Edge drops every SYN (decoy rule)' : 'Backlog FULL: new SYN dropped. A real user cannot connect!',
    dropImpact: { health: 1.4 },
    fields: fields({
      srcIp: src,
      dstIp: WEB,
      protocol: 'TCP',
      transport: 'TCP',
      srcPort: sport,
      dstPort: 443,
      flags: 'SYN',
      size: 60,
      info: `${sport} → 443 [SYN] Seq=0 Win=64240`,
      payload: '(handshake step 1 of 3: "Can we talk?")',
    }),
    explain: 'Step 1 of the TCP 3-way handshake: the client sends SYN. The server will reserve a slot in its backlog and answer SYN-ACK.',
    simple: 'A visitor knocks and says "Can we talk?"',
    reply: tpl({
      kind: 'normal',
      legit: true,
      fields: fields({
        srcIp: WEB,
        dstIp: src,
        protocol: 'TCP',
        transport: 'TCP',
        srcPort: 443,
        dstPort: sport,
        flags: 'SYN, ACK',
        size: 60,
        info: `443 → ${sport} [SYN, ACK] ${ctx.has('syn-cookies') ? '(SYN cookie)' : ''}`,
        payload: '(handshake step 2 of 3: "Sure, I saved you a seat.")',
      }),
      explain: 'Step 2: the server replies SYN-ACK and keeps a half-open entry waiting for the final ACK.',
      simple: 'The server says "Sure! I saved you a seat."',
      reply: tpl({
        kind: 'normal',
        legit: true,
        tags: ['handshake-complete'],
        fields: fields({
          srcIp: src,
          dstIp: WEB,
          protocol: 'TCP',
          transport: 'TCP',
          srcPort: sport,
          dstPort: 443,
          flags: 'ACK',
          size: 52,
          info: `${sport} → 443 [ACK] connection ESTABLISHED`,
          payload: '(handshake step 3 of 3: "Great, I\'m here.")',
        }),
        explain: 'Step 3: the client confirms with ACK. The half-open entry becomes an established connection and leaves the backlog.',
        simple: 'The visitor says "Great, I\'m here!" and sits down.',
      }),
    }),
  });
}

function floodSyn(ctx: SimContext): PacketTemplate {
  const sport = ephemeral();
  const src = pick(ATTACK_POOL);
  const cookies = ctx.has('syn-cookies');
  const limited = ctx.has('per-ip-limit') && Math.random() < 0.7;
  const dropAll = ctx.has('drop-syn');
  return tpl({
    kind: 'malicious',
    legit: false,
    tags: ['syn-flood'],
    blockAt: dropAll || limited ? 'edge' : undefined,
    blockReason: dropAll ? 'Edge drops every SYN' : `Per-IP limit: ${src} exceeded 20 new connections/sec`,
    fields: fields({
      srcIp: src,
      dstIp: WEB,
      protocol: 'TCP',
      transport: 'TCP',
      srcPort: sport,
      dstPort: 443,
      flags: 'SYN',
      size: 60,
      ttl: 47,
      info: `${sport} → 443 [SYN] (flood)`,
      payload: '(empty: the attacker will never send the final ACK)',
    }),
    explain: 'A flood SYN. The attacker sends thousands of handshake openers and never completes them. Each one makes the server reserve a backlog slot and wait.',
    simple: 'Someone knocks, says "Can we talk?", and runs away, thousands of times, until all the seats are "saved" for nobody.',
    danger: 'Thousands of SYNs with no matching ACK, from a few rotating sources: SYN flood.',
    reply: tpl({
      kind: cookies ? 'neutralized' : 'suspicious',
      legit: false,
      tags: [cookies ? 'syn-cookie' : 'half-open'],
      fields: fields({
        srcIp: WEB,
        dstIp: src,
        protocol: 'TCP',
        transport: 'TCP',
        srcPort: 443,
        dstPort: sport,
        flags: 'SYN, ACK',
        size: 60,
        info: cookies ? `443 → ${sport} [SYN, ACK] cookie-encoded seq, no state kept` : `443 → ${sport} [SYN, ACK] waiting… (half-open)`,
        payload: cookies
          ? 'Seq number encodes a cryptographic cookie. No backlog slot used.'
          : 'Backlog slot reserved. Waiting for an ACK that will never come.',
      }),
      explain: cookies
        ? 'With SYN cookies, the server encodes the connection info inside the sequence number and stores nothing. If a real ACK comes back, it rebuilds the connection from the cookie.'
        : 'A half-open connection: the server is holding a seat for a client who will never return.',
      simple: cookies
        ? 'Instead of saving a seat, the server hands out a magic ticket. Only real visitors come back with it.'
        : 'The server is holding a seat for a ghost.',
    }),
  });
}

export const mission5: MissionConfig = {
  id: 5,
  title: 'DoS & TCP SYN Flood',
  subtitle: 'Thousands of hellos, zero goodbyes.',
  osi: { layers: 'L4', label: 'Transport — TCP handshake' },
  icon: 'hourglass',
  briefing: {
    normal:
      'Every TCP connection starts with a 3-way handshake: client SYN → server SYN-ACK → client ACK. Between steps 2 and 3, the server keeps a "half-open" entry in a limited backlog queue (here: 128 slots).',
    analogy: 'It\'s like a restaurant taking a reservation: they hold the table until you arrive.',
    exploit:
      'In a SYN flood, the attacker sends SYN after SYN (often from spoofed or rotating IPs) and never sends the final ACK. The backlog fills with half-open entries, and real users\' SYNs are dropped: denial of service.',
    simpleNormal: 'To start talking, computers do a quick three-step "hello, hello back, great!" The server saves a seat after the second hello.',
    simpleExploit: 'Pranksters book every table and never show up, so real customers are turned away.',
    stakes: 'A single machine can take a server offline without ever breaking in. Availability is a security property too.',
  },
  glossaryTerms: ['three-way-handshake', 'syn-flood', 'half-open', 'backlog', 'syn-cookies', 'dos', 'rate-limiting', 'tcp'],
  topology: {
    nodes: [
      { id: 'ua', label: 'User A', type: 'client', x: 0.08, y: 0.18, ip: UA, mac: '02:00:5e:10:00:21', role: 'Real customer', zone: 'internet' },
      { id: 'ub', label: 'User B', type: 'client', x: 0.08, y: 0.5, ip: UB, mac: '02:00:5e:10:00:22', role: 'Real customer', zone: 'internet' },
      { id: 'atk', label: 'Attacker', type: 'attacker', x: 0.08, y: 0.84, ip: '203.0.113.66-69', mac: '02:00:5e:10:00:66', role: 'Flooding host rotating through 4 source IPs', zone: 'internet' },
      { id: 'edge', label: 'Edge Router', type: 'router', x: 0.45, y: 0.5, ip: '10.0.0.1', mac: '00:1a:2b:3c:4d:01', role: 'Internet edge with connection-tracking', zone: 'dmz', firewall: true },
      { id: 'web', label: 'Web Server', type: 'web', x: 0.86, y: 0.5, ip: WEB, mac: '00:1a:2b:3c:4d:10', role: 'Public web application (backlog: 128 half-open slots)', zone: 'internal', openPorts: [443] },
    ],
    links: [
      { from: 'ua', to: 'edge' },
      { from: 'ub', to: 'edge' },
      { from: 'atk', to: 'edge' },
      { from: 'edge', to: 'web' },
    ],
  },
  tutorial: [
    step.observe(
      'Healthy handshakes',
      'Two real users connect to the Web Server. Watch each connection: a SYN goes out, a SYN-ACK comes back, then a final ACK. Three green packets per connection.',
      'Two customers say hello to the website. Each hello takes three quick messages.',
    ),
    step.inspectNormal(
      'Inspect the handshake',
      'Click a green packet and read its Flags field: SYN, SYN-ACK or ACK.',
      'Click a green dot and look at the "Flags": it says which of the three hellos it is.',
    ),
    step.readInspector(
      'Half-open, then established',
      'After SYN-ACK, the server holds a half-open slot until the ACK arrives. Then the connection is established and the slot is freed. The server only has 128 of those slots.',
      'After the second hello, the server holds a seat. Once the visitor says "I\'m here", the seat is used for real. There are only 128 seats.',
    ),
    step.launch(
      'Unleash the flood',
      'Press the button to start the SYN flood (slow-mo). Watch the yellow backlog bar under the Web Server.',
      'Press the button and watch the seat chart under the website fill up.',
    ),
    step.inspectAttack(
      'Ghost connections',
      'Red SYNs pour in from rotating attacker IPs; amber SYN-ACKs go back and nobody ever answers. Click one of them.',
      'Click a red or orange dot. These are hellos from pranksters who never come back.',
    ),
    step.inspectNode(
      'web',
      'Watch the queue fill',
      'Click the Web Server. The connection queue shows half-open entries piling up. When it hits 100%, real users\' SYNs are dropped.',
      'Click the website. Its seats are filling with ghosts. When it\'s full, real customers get turned away.',
    ),
    step.ready(
      'Your mission',
      'In defense mode: enable SYN cookies (no state until the ACK proves the client is real), shorten the half-open timeout, and apply per-IP connection limits at the edge. Avoid blocking all SYNs. That would block everyone!',
      'Next: hand out magic tickets instead of saving seats, free up seats faster, and limit how often one visitor can knock. Don\'t lock the front door!',
    ),
  ],
  defenseIntro:
    'ALERT: SYN rate on the Web Server is 40x normal and the half-open backlog is climbing. Real customers will be locked out when it hits 100%. Enable SYN cookies, shorten timeouts and limit per-IP connections!',
  defenses: [
    {
      id: 'syn-cookies',
      label: 'Enable SYN Cookies',
      category: 'host',
      kind: 'toggle',
      correct: true,
      description: 'Encode connection state in the SYN-ACK sequence number instead of the backlog, so unanswered SYNs cost the server no memory.',
      simple: 'Give each knocker a magic ticket instead of saving them a seat.',
    },
    {
      id: 'short-timeout',
      label: 'Shorten Half-Open Timeout (75s → 5s)',
      category: 'host',
      kind: 'toggle',
      correct: true,
      description: 'Expire unanswered half-open connections quickly so slots free up faster.',
      simple: 'If a guest doesn\'t show up in 5 seconds, give their seat away.',
    },
    {
      id: 'per-ip-limit',
      label: 'Per-IP Connection Limit (20/s)',
      category: 'firewall',
      kind: 'toggle',
      correct: true,
      description: 'The edge router drops new connection attempts from any source exceeding 20 per second.',
      simple: 'Each person may only knock 20 times a second.',
    },
    {
      id: 'drop-syn',
      label: 'Drop All Incoming SYN Packets',
      category: 'firewall',
      kind: 'toggle',
      correct: false,
      description: 'Block every TCP SYN at the edge.',
      simple: 'Stop anyone from saying hello.',
      collateral: {
        text: 'Every TCP connection starts with a SYN, so this blocks all real customers too. The flood "stops" because the website is effectively offline. Turn it off and make the server resilient instead.',
        healthPerSec: 4,
      },
    },
  ],
  objectives: [
    {
      id: 'inspect',
      text: 'Inspect the Web Server\'s connection queue',
      hint1: 'The damage is happening inside the server\'s memory. Look at it.',
      hint2: 'Click the Web Server node to see half-open vs established connections.',
      check: (ctx) => ctx.inspectedNodes.has('web'),
    },
    {
      id: 'cookies',
      text: 'Stop half-open entries from consuming memory',
      hint1: 'What if the server didn\'t store anything until the client proves it\'s real?',
      hint2: 'Switch on "Enable SYN Cookies".',
      check: (ctx) => ctx.has('syn-cookies'),
    },
    {
      id: 'timeout',
      text: 'Free stale slots faster',
      hint1: 'Half-open entries wait 75 seconds by default.',
      hint2: 'Switch on "Shorten Half-Open Timeout (75s → 5s)".',
      check: (ctx) => ctx.has('short-timeout'),
    },
    {
      id: 'limit',
      text: 'Throttle abusive sources at the edge',
      hint1: 'A handful of IPs are sending far more SYNs than any human could.',
      hint2: 'Switch on "Per-IP Connection Limit (20/s)".',
      check: (ctx) => ctx.has('per-ip-limit'),
    },
    {
      id: 'drain',
      text: 'Bring the backlog below 50%',
      hint1: 'Once defenses are in place, the queue drains on its own.',
      hint2: 'Keep SYN cookies on and wait a few seconds for the yellow bar to drop.',
      check: (ctx) => backlog(ctx) < 50,
    },
  ],
  behavior: {
    initState: () => ({ backlog: 0 }),
    update(ctx, dt) {
      const cookies = ctx.has('syn-cookies');
      const limited = ctx.has('per-ip-limit');
      const short = ctx.has('short-timeout');
      let inflow = 0;
      if (ctx.attackActive && !ctx.has('drop-syn')) {
        inflow = 38 * (limited ? 0.3 : 1);
        if (cookies) inflow = 0;
      }
      const outflow = cookies ? 30 : short ? 26 : 3;
      ctx.state.backlog = Math.max(0, Math.min(100, backlog(ctx) + (inflow - outflow) * dt));
      if (backlog(ctx) > 85) ctx.damage(2.4 * dt, 0);
    },
    streams(ctx) {
      const out: StreamSpec[] = [
        { id: 'ua', path: ['ua', 'edge', 'web'], rate: 0.5, template: () => legitHandshake(UA, 'User A', ctx) },
        { id: 'ub', path: ['ub', 'edge', 'web'], rate: 0.5, template: () => legitHandshake(UB, 'User B', ctx) },
      ];
      if (ctx.attackActive) out.push({ id: 'flood', path: ['atk', 'edge', 'web'], rate: 4.5, template: () => floodSyn(ctx) });
      return out;
    },
    onRuleAdded(_ctx, rule) {
      if (rule.action === 'DENY' && ATTACK_POOL.includes(rule.srcIp)) {
        return 'That blocks one of the attacker\'s rotating IPs. Real floods use many (often spoofed) sources, so make the server itself resilient with SYN cookies and limits.';
      }
      if (rule.action === 'DENY' && rule.destPort === '443') return 'Port 443 is the website itself. Blocking it takes the site offline.';
      return undefined;
    },
    gauges(ctx) {
      return [{ nodeId: 'web', label: 'SYN backlog', value: backlog(ctx) / 100 }];
    },
    nodeStatus(ctx, id) {
      if (id === 'web') {
        if (ctx.has('drop-syn')) return 'offline';
        if (ctx.has('syn-cookies') && backlog(ctx) < 50) return 'protected';
        return backlog(ctx) > 60 ? 'attacked' : 'healthy';
      }
      if (id === 'edge' && ctx.has('per-ip-limit')) return 'protected';
      return undefined;
    },
    nodeDetails(ctx, id) {
      if (id === 'web') {
        const b = backlog(ctx);
        const halfOpen = Math.round((b / 100) * BACKLOG_SLOTS);
        return [
          {
            title: 'TCP Connection Queue',
            rows: [
              { key: 'Half-open (SYN_RECV)', value: `${halfOpen} / ${BACKLOG_SLOTS}`, flag: b > 85 ? 'bad' : b > 50 ? 'warn' : 'good' },
              { key: 'Established', value: b >= 95 ? '3 (new users rejected)' : '42', flag: b >= 95 ? 'bad' : undefined },
              { key: 'SYN cookies', value: ctx.has('syn-cookies') ? 'Enabled' : 'Disabled', flag: ctx.has('syn-cookies') ? 'good' : 'warn' },
              { key: 'Half-open timeout', value: ctx.has('short-timeout') ? '5 s' : '75 s', flag: ctx.has('short-timeout') ? 'good' : 'warn' },
            ],
            note: b >= 95 ? 'Backlog FULL: legitimate SYNs are being dropped.' : undefined,
          },
        ];
      }
      if (id === 'edge') {
        return [
          {
            title: 'Edge Connection Tracking',
            rows: [
              { key: 'New SYN/sec', value: ctx.attackActive ? '~4,800' : '~12', flag: ctx.attackActive ? 'bad' : undefined },
              { key: 'Top sources', value: ATTACK_POOL.join(', ') },
              { key: 'Per-IP limit', value: ctx.has('per-ip-limit') ? '20 new conns/s' : 'None', flag: ctx.has('per-ip-limit') ? 'good' : 'warn' },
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
      scenario: 'You see 5,000 half-open SYN packets per second from rotating IPs. The server\'s SYN_RECV count is at its maximum and real users time out.',
      question: 'What is happening, and what stops it at the server?',
      options: [
        'Port scan; close unused ports',
        'SYN flood exhausting the backlog; enable SYN cookies (plus shorter timeouts and rate limits)',
        'ARP spoofing; enable DAI',
        'DNS poisoning; flush the cache',
      ],
      correctIndex: 1,
      explanation: 'Half-open connections piling up = SYN flood. SYN cookies remove the per-connection memory cost; timeouts and per-IP limits add depth.',
    },
    {
      id: 'q2',
      scenario: 'A junior analyst proposes dropping all inbound TCP SYN packets at the firewall to stop the flood.',
      question: 'Why is that a bad idea?',
      options: [
        'SYN packets are encrypted',
        'Every legitimate TCP connection begins with a SYN, so it blocks all real users',
        'Firewalls cannot see TCP flags',
        'It would make the flood stronger',
      ],
      correctIndex: 1,
      explanation: 'It achieves the attacker\'s goal for them: nobody can connect. Mitigations must separate real clients from fake ones.',
    },
  ],
  summary: {
    redTeam: [
      'Sends masses of SYNs, often with spoofed or rotating source IPs.',
      'Never sends the final ACK, leaving half-open connections.',
      'Exhausts the server\'s backlog so real users are refused.',
    ],
    blueTeam: [
      'SYN cookies: no state until the client completes the handshake.',
      'Shorter half-open timeouts and larger backlogs.',
      'Per-IP connection rate limits at the edge.',
      'Never "fix" DoS by blocking all users.',
    ],
    takeaway: 'Make the cost of a fake hello zero, and the attacker\'s flood loses its power.',
  },
  parTime: 80,
};
