import type { MissionConfig, PacketTemplate, SimContext, StreamSpec } from '../../types/network';
import { cipher, ephemeral, fields, hex, step, tpl } from './helpers';

const ADMIN = '10.0.0.5';
const SRV = '10.0.0.10';
const USER = '198.51.100.23';
const ATK = '203.0.113.66';

const ingressActive = (ctx: SimContext) =>
  ctx.has('ingress') || ctx.blocks({ srcIp: ADMIN, dstPort: 443, transport: 'TCP' });
const tokenValid = (ctx: SimContext) => (ctx.state.tokenValid ?? 1) === 1;

function sessionToken(ctx: SimContext): string {
  return 'sess_' + (ctx.state.tokenGen ?? 1).toString(16).padStart(2, '0') + '7f3a9c';
}

function spoofed(ctx: SimContext): PacketTemplate {
  return tpl({
    kind: 'malicious',
    legit: false,
    tags: ['spoofed'],
    blockAt: ctx.has('ingress') ? 'edge' : undefined,
    blockReason: 'Ingress filter (BCP 38): packet claims internal source 10.0.0.5 but arrived on the internet interface — dropped',
    fields: fields({
      srcIp: ADMIN,
      dstIp: SRV,
      srcMac: '02:00:5e:10:00:66',
      dstMac: '00:1a:2b:3c:4d:01',
      protocol: 'HTTP',
      transport: 'TCP',
      srcPort: ephemeral(),
      dstPort: 443,
      flags: 'PSH, ACK',
      size: 210,
      ttl: 49,
      payload: 'POST /admin/users HTTP/1.1\nX-Trusted-Admin: by-source-ip\n\naction=create&user=backdoor&role=superuser',
      info: 'POST /admin/users (src claims 10.0.0.5)',
    }),
    explain: `The source IP says ${ADMIN} (the internal Admin PC), but this packet entered from the internet edge. IP headers are just text the sender writes, and nothing stops an attacker from writing someone else's address. The server trusts "requests from 10.0.0.5", so it obeys.`,
    simple: 'The attacker wrote the boss\'s return address on their letter. The server trusts the return address, so it follows the fake order.',
    danger: 'An internal source address arriving from outside is impossible in a legit network. Also note TTL 49: the real Admin PC is one hop away (TTL 64).',
    impact: { health: 1.5, conf: 2 },
  });
}

function replay(ctx: SimContext): PacketTemplate {
  const rejected = !tokenValid(ctx) || ctx.has('nonces');
  return tpl({
    kind: 'malicious',
    legit: false,
    tags: ['replay'],
    blockAt: rejected ? 'srv' : undefined,
    blockReason: ctx.has('nonces')
      ? 'Replay rejected: request nonce already used / signature timestamp expired'
      : 'Session invalid: token was revoked — 401 Unauthorized',
    fields: fields({
      srcIp: ATK,
      dstIp: SRV,
      srcMac: '02:00:5e:10:00:66',
      dstMac: '00:1a:2b:3c:4d:01',
      protocol: 'HTTP',
      transport: 'TCP',
      srcPort: ephemeral(),
      dstPort: 443,
      flags: 'PSH, ACK',
      size: 260,
      payload: `GET /account/transfer?to=ATK-999&amount=900 HTTP/1.1\nCookie: session=${ctx.state.stolenGen ? 'sess_' + ctx.state.stolenGen.toString(16).padStart(2, '0') + '7f3a9c' : sessionToken(ctx)}\nX-Nonce: 1f2e3d (reused)`,
      info: 'GET /account/transfer (replayed session cookie)',
    }),
    explain: 'The attacker sniffed the Remote User\'s session cookie earlier and is replaying it. To the server, whoever presents the cookie is the user: no password needed.',
    simple: 'The attacker copied someone\'s wristband at a concert and walks in wearing it.',
    danger: 'Same session cookie used from a completely different IP and device, with a reused nonce.',
    impact: { conf: 3 },
  });
}

function userTraffic(ctx: SimContext): PacketTemplate {
  const secure = ctx.has('secure-cookies');
  const tok = sessionToken(ctx);
  const disabled = ctx.has('disable-admin');
  return tpl({
    kind: secure ? 'encrypted' : 'normal',
    legit: true,
    legitDesc: 'Remote User using their account',
    tags: [secure ? 'secure-session' : 'plain-session'],
    blockAt: disabled ? 'srv' : undefined,
    blockReason: 'Admin panel disabled: 503 Service Unavailable',
    dropImpact: { health: 0.8 },
    fields: secure
      ? fields({
          srcIp: USER,
          dstIp: SRV,
          protocol: 'TLS 1.3',
          transport: 'TCP',
          srcPort: ephemeral(),
          dstPort: 443,
          flags: 'PSH, ACK',
          size: 540,
          payload: cipher(24) + `\n(inside: Cookie: __Host-session=…; Secure; HttpOnly; SameSite=Strict  X-Nonce: ${hex(4)})`,
          info: 'Application Data (secure session)',
        })
      : fields({
          srcIp: USER,
          dstIp: SRV,
          protocol: 'HTTP',
          transport: 'TCP',
          srcPort: ephemeral(),
          dstPort: 80,
          flags: 'PSH, ACK',
          size: 320,
          payload: `GET /account HTTP/1.1\nHost: panel.corp.example\nCookie: session=${tok}`,
          info: 'GET /account (cookie in plaintext)',
        }),
    explain: secure
      ? 'The session cookie is now marked Secure (only sent over TLS) and HttpOnly (scripts can\'t read it), and each request carries a fresh nonce. A copy of an old request is worthless.'
      : 'A logged-in user\'s request. The session cookie travels in plaintext, so anyone on the path can copy it.',
    simple: secure ? 'The wristband is now invisible to onlookers and changes every time you use it.' : 'The user\'s wristband is visible to anyone watching.',
    danger: secure ? undefined : 'Session token exposed in cleartext; it can be stolen and replayed.',
  });
}

function adminTraffic(ctx: SimContext): PacketTemplate {
  const disabled = ctx.has('disable-admin');
  return tpl({
    kind: 'encrypted',
    legit: true,
    legitDesc: 'real Admin PC managing the panel',
    blockAt: disabled ? 'srv' : undefined,
    blockReason: 'Admin panel disabled: 503 Service Unavailable',
    dropImpact: { health: 0.8 },
    fields: fields({
      srcIp: ADMIN,
      dstIp: SRV,
      srcMac: '00:1a:2b:3c:4d:05',
      dstMac: '00:1a:2b:3c:4d:10',
      protocol: 'TLS 1.3',
      transport: 'TCP',
      srcPort: ephemeral(),
      dstPort: 443,
      flags: 'PSH, ACK',
      size: 480,
      ttl: 64,
      payload: cipher(20),
      info: 'Admin dashboard (internal)',
    }),
    explain: 'The real admin, on the internal network. This traffic never crosses the edge router, so edge rules about 10.0.0.5 don\'t affect it.',
    simple: 'The real boss, working from inside the office.',
  });
}

export const mission7: MissionConfig = {
  id: 7,
  title: 'IP Spoofing & Session Hijacking',
  subtitle: 'Forged return addresses and stolen wristbands.',
  osi: { layers: 'L3 / L4 / L7', label: 'IP headers, TCP sessions & HTTP cookies' },
  icon: 'masks',
  briefing: {
    normal:
      'Each IP packet carries a source address, and the receiver sends replies there. After you log in to a website, the server gives your browser a session cookie; presenting that cookie on every request proves you are still you.',
    analogy: 'A source IP is a return address on an envelope; a session cookie is a concert wristband that lets you back in without showing your ticket.',
    exploit:
      'Anyone can write any return address: IP spoofing lets an outsider pretend to be a trusted internal host (10.0.0.5) and bypass "trust by IP" rules. Separately, a sniffed session cookie can be replayed to impersonate a logged-in user without their password.',
    simpleNormal: 'Messages have return addresses, and websites give you a wristband after you log in.',
    simpleExploit: 'A trickster writes the boss\'s return address on their letter, or copies someone\'s wristband to sneak in.',
    stakes: 'Trust based on "where a packet says it came from" or "who holds this token" fails without verification.',
  },
  glossaryTerms: ['ip-spoofing', 'ingress-filtering', 'session-hijacking', 'replay-attack', 'nonce', 'secure-cookie', 'ttl'],
  topology: {
    nodes: [
      { id: 'user', label: 'Remote User', type: 'laptop', x: 0.07, y: 0.18, ip: USER, mac: '—', role: 'Logged-in customer on the internet', zone: 'internet' },
      { id: 'atk', label: 'Attacker', type: 'attacker', x: 0.07, y: 0.72, ip: ATK, mac: '02:00:5e:10:00:66', role: 'External attacker with a sniffed session cookie', zone: 'internet' },
      { id: 'edge', label: 'Edge Router', type: 'router', x: 0.36, y: 0.45, ip: '10.0.0.1', mac: '00:1a:2b:3c:4d:01', role: 'Border between internet and internal network', zone: 'dmz', firewall: true },
      { id: 'sw', label: 'Core Switch', type: 'switch', x: 0.6, y: 0.55, ip: '10.0.0.2', mac: '00:1a:2b:3c:4d:02', role: 'Internal switching', zone: 'internal' },
      { id: 'admin', label: 'Admin PC', type: 'workstation', x: 0.42, y: 0.88, ip: ADMIN, mac: '00:1a:2b:3c:4d:05', role: 'Trusted internal admin workstation', zone: 'internal' },
      { id: 'srv', label: 'Admin Panel', type: 'web', x: 0.9, y: 0.45, ip: SRV, mac: '00:1a:2b:3c:4d:10', role: 'Web app that trusts requests from 10.0.0.5', zone: 'internal', openPorts: [80, 443] },
    ],
    links: [
      { from: 'user', to: 'edge' },
      { from: 'atk', to: 'edge' },
      { from: 'edge', to: 'sw' },
      { from: 'admin', to: 'sw' },
      { from: 'sw', to: 'srv' },
    ],
  },
  tutorial: [
    step.observe(
      'Two kinds of trust',
      'The Admin PC (10.0.0.5) manages the Admin Panel from inside. The Panel trusts any request whose source IP is 10.0.0.5. The Remote User accesses their account with a session cookie.',
      'The server trusts the boss\'s address, and trusts anyone wearing a valid wristband.',
    ),
    step.inspectNormal(
      'Look at the session cookie',
      'Click a green packet from the Remote User.',
      'Click a green dot from the remote user.',
    ),
    step.readInspector(
      'A token in plaintext',
      'The payload contains "Cookie: session=…". That string IS the login. It travels over plain HTTP, so anyone who copies it can become this user.',
      'That code in the message is the user\'s wristband, written where anyone can see it.',
    ),
    step.launch(
      'Start the impersonation',
      'Press the button. The attacker will send packets with a forged source of 10.0.0.5, and replay the stolen session cookie.',
      'Press the button. The trickster starts faking the boss\'s address and using the copied wristband.',
    ),
    step.inspectTag(
      'spoofed',
      'Inspect a spoofed packet',
      'Click a red packet traveling from the Attacker through the Edge Router. Its Source IP says 10.0.0.5, yet it arrived from the internet. Compare its TTL (49) to the real admin\'s (64).',
      'Click a red dot from the attacker. It claims to come from the boss, but it came from outside!',
    ),
    step.inspectNode(
      'edge',
      'The edge knows better',
      'Click the Edge Router. It knows which address ranges live behind each interface. A packet from 10.0.0.0/8 arriving on the internet side is always forged: that\'s what ingress filtering (BCP 38) checks.',
      'Click the router. It knows the boss lives inside, so a letter from "the boss" arriving from outside must be fake.',
    ),
    step.ready(
      'Your mission',
      'In defense mode: enable ingress filtering at the edge, invalidate the stolen sessions, mark cookies Secure/HttpOnly over TLS, and require per-request nonces so replays fail.',
      'Next: make the router reject fake inside addresses, cancel the stolen wristbands, hide new ones, and make every wristband single-use.',
    ),
  ],
  defenseIntro:
    'ALERT: The Admin Panel is creating unknown superusers "from 10.0.0.5" while the admin is at lunch, and a customer\'s account is making transfers from a foreign IP. Spoofing + session hijacking! Lock it down.',
  defenses: [
    {
      id: 'ingress',
      label: 'Ingress Filtering (BCP 38)',
      category: 'firewall',
      kind: 'toggle',
      correct: true,
      description: 'The edge router drops packets arriving from the internet that claim an internal or impossible source address.',
      simple: 'The router throws away outside letters that claim to come from inside.',
    },
    {
      id: 'invalidate',
      label: 'Invalidate All Active Sessions',
      category: 'response',
      kind: 'action',
      correct: true,
      description: 'Revoke every session token server-side so stolen cookies stop working; users log in again.',
      simple: 'Cancel every wristband so copies are worthless.',
    },
    {
      id: 'secure-cookies',
      label: 'Secure + HttpOnly Cookies over TLS',
      category: 'crypto',
      kind: 'toggle',
      correct: true,
      description: 'Serve the app only over HTTPS and mark session cookies Secure, HttpOnly and SameSite so they can\'t be sniffed or read by scripts.',
      simple: 'New wristbands are hidden from onlookers.',
    },
    {
      id: 'nonces',
      label: 'Require Cryptographic Nonces',
      category: 'crypto',
      kind: 'toggle',
      correct: true,
      description: 'Each sensitive request must carry a one-time, signed nonce/timestamp. Replayed requests are rejected.',
      simple: 'Every request needs a fresh single-use code, so copying an old one doesn\'t work.',
    },
    {
      id: 'disable-admin',
      label: 'Disable the Admin Panel',
      category: 'host',
      kind: 'toggle',
      correct: false,
      description: 'Take the panel offline.',
      simple: 'Turn off the website.',
      collateral: {
        text: 'The attack stopped, but so did the business: admins and customers are locked out. The flaw is trusting unverified identity, so fix the trust instead. Turn this back on.',
        healthPerSec: 3,
      },
    },
  ],
  objectives: [
    {
      id: 'inspect',
      text: 'Inspect a spoofed packet',
      hint1: 'Look for a packet claiming to be from the admin but coming from outside.',
      hint2: 'Click a red packet from the Attacker whose Source IP is 10.0.0.5 (or find it in the Traffic Feed).',
      check: (ctx) => ctx.inspectedTags.has('spoofed'),
    },
    {
      id: 'ingress',
      text: 'Drop forged internal sources at the edge',
      hint1: 'The edge router knows 10.0.0.0/8 should never arrive from the internet.',
      hint2: 'Switch on "Ingress Filtering (BCP 38)" (or add a DENY rule for Src 10.0.0.0/8).',
      check: ingressActive,
    },
    {
      id: 'secure',
      text: 'Stop session cookies leaking in plaintext',
      hint1: 'The cookie was stolen because it traveled unencrypted.',
      hint2: 'Switch on "Secure + HttpOnly Cookies over TLS".',
      check: (ctx) => ctx.has('secure-cookies'),
    },
    {
      id: 'invalidate',
      text: 'Revoke the stolen session',
      hint1: 'The attacker already has a valid token. Make it worthless.',
      hint2: 'Press "Invalidate All Active Sessions" (after securing cookies, or the new token gets stolen too).',
      check: (ctx) => ctx.has('invalidate') && !tokenValid(ctx),
    },
    {
      id: 'nonces',
      text: 'Make captured requests unreplayable',
      hint1: 'Even a valid request should only work once.',
      hint2: 'Switch on "Require Cryptographic Nonces".',
      check: (ctx) => ctx.has('nonces'),
    },
  ],
  behavior: {
    initState: () => ({ tokenValid: 1, tokenGen: 1, stolenGen: 1, restealTimer: 0 }),
    update(ctx, dt) {
      if (!ctx.attackActive) return;
      if (!tokenValid(ctx) && !ctx.has('secure-cookies')) {
        ctx.state.restealTimer += dt;
        if (ctx.state.restealTimer > 6) {
          ctx.state.restealTimer = 0;
          ctx.state.tokenValid = 1;
          ctx.state.stolenGen = ctx.state.tokenGen;
          ctx.log(ATK, SRV, 'HTTP', 'Attacker sniffed the NEW plaintext session cookie', 'malicious');
          if (ctx.mode === 'defense') {
            ctx.say('The user logged in again over plain HTTP and the attacker sniffed the new cookie! Secure the cookies, then invalidate again.', 'warn');
          }
        }
      }
    },
    onAction(ctx, id) {
      if (id === 'invalidate') {
        ctx.state.tokenValid = 0;
        ctx.state.tokenGen = (ctx.state.tokenGen ?? 1) + 1;
        ctx.state.restealTimer = 0;
        ctx.log(SRV, SRV, 'APP', 'All sessions revoked; users must re-authenticate', 'neutralized');
        if (!ctx.has('secure-cookies')) {
          ctx.say('Sessions revoked. But new cookies still travel in plaintext and will be stolen again soon.', 'warn');
        }
      }
    },
    streams(ctx) {
      const out: StreamSpec[] = [
        { id: 'admin', path: ['admin', 'sw', 'srv'], rate: 0.45, template: () => adminTraffic(ctx) },
        { id: 'user', path: ['user', 'edge', 'sw', 'srv'], rate: 0.6, template: () => userTraffic(ctx) },
      ];
      if (ctx.attackActive) {
        out.push({ id: 'spoof', path: ['atk', 'edge', 'sw', 'srv'], rate: 0.8, template: () => spoofed(ctx) });
        out.push({ id: 'replay', path: ['atk', 'edge', 'sw', 'srv'], rate: 0.7, template: () => replay(ctx) });
      }
      return out;
    },
    onRuleAdded(_ctx, rule) {
      if (rule.action === 'DENY' && (rule.srcIp === ADMIN || rule.srcIp.startsWith('10.'))) {
        return 'Nice: that\'s manual ingress filtering. The real Admin PC is internal and never crosses the edge, so it isn\'t affected.';
      }
      if (rule.action === 'DENY' && rule.srcIp === ATK) {
        return 'This blocks the attacker\'s current IP, but spoofers can use any source address. Validate sources structurally (ingress filtering) and fix session trust.';
      }
      return undefined;
    },
    nodeStatus(ctx, id) {
      if (id === 'srv') {
        if (ctx.has('disable-admin')) return 'offline';
        const safe = ingressActive(ctx) && (ctx.has('nonces') || !tokenValid(ctx));
        return ctx.attackActive && !safe ? 'attacked' : safe ? 'protected' : 'healthy';
      }
      if (id === 'edge') return ingressActive(ctx) ? 'protected' : ctx.attackActive ? 'attacked' : 'healthy';
      if (id === 'user') return ctx.has('secure-cookies') ? 'protected' : ctx.attackActive && tokenValid(ctx) ? 'attacked' : 'healthy';
      return undefined;
    },
    nodeDetails(ctx, id) {
      if (id === 'edge') {
        return [
          {
            title: 'Interface Address Expectations',
            rows: [
              { key: 'eth0 (internet)', value: 'Any public address. NEVER 10.0.0.0/8', flag: 'warn' },
              { key: 'eth1 (internal)', value: '10.0.0.0/8 only' },
              { key: 'Ingress filtering', value: ingressActive(ctx) ? 'ON: spoofed internal sources dropped' : 'OFF', flag: ingressActive(ctx) ? 'good' : 'bad' },
              { key: 'Packets from 10.0.0.5 seen on eth0', value: ctx.attackActive ? 'Many (impossible!)' : '0', flag: ctx.attackActive ? 'bad' : undefined },
            ],
          },
        ];
      }
      if (id === 'srv') {
        return [
          {
            title: 'Session & Trust Settings',
            rows: [
              { key: 'Trust rule', value: 'Requests from 10.0.0.5 skip login', flag: 'bad' },
              { key: 'Stolen token valid?', value: tokenValid(ctx) ? 'YES' : 'Revoked', flag: tokenValid(ctx) ? 'bad' : 'good' },
              { key: 'Cookie flags', value: ctx.has('secure-cookies') ? 'Secure; HttpOnly; SameSite=Strict' : 'none (plain HTTP)', flag: ctx.has('secure-cookies') ? 'good' : 'bad' },
              { key: 'Replay protection', value: ctx.has('nonces') ? 'Signed nonce + timestamp required' : 'None', flag: ctx.has('nonces') ? 'good' : 'warn' },
            ],
            note: 'Long-term fix: require real authentication (MFA) for admin actions instead of trusting source IPs.',
          },
        ];
      }
      return [];
    },
  },
  quiz: [
    {
      id: 'q1',
      scenario: 'Your border router logs packets arriving on its internet-facing interface with source address 192.168.10.4, an address used only inside your LAN.',
      question: 'What should the router do?',
      options: [
        'Forward them; the source must be a remote employee',
        'Drop them: internal source addresses arriving from outside are spoofed (ingress filtering / BCP 38)',
        'Reply with a TCP RST',
        'Add 192.168.10.4 to the trusted list',
      ],
      correctIndex: 1,
      explanation: 'A packet can\'t legitimately arrive from the internet with your private internal source. Ingress filtering drops it.',
    },
    {
      id: 'q2',
      scenario: 'An attacker captured a user\'s session cookie over café Wi-Fi and is using it from another country. You revoke all sessions, but an hour later it happens again.',
      question: 'What did you miss?',
      options: [
        'You should have blocked the attacker\'s country',
        'The new cookie still travels without TLS/Secure flags, and requests lack replay protection',
        'You need a faster server',
        'Session cookies should be longer',
      ],
      correctIndex: 1,
      explanation: 'Revocation only helps if new tokens can\'t be stolen and replayed: TLS + Secure/HttpOnly cookies + nonces.',
    },
  ],
  summary: {
    redTeam: [
      'Forges the source IP to impersonate a trusted internal host.',
      'Exploits "trust by IP" rules that skip authentication.',
      'Steals plaintext session cookies and replays them.',
    ],
    blueTeam: [
      'Ingress filtering (BCP 38) at the edge to drop impossible sources.',
      'Revoke compromised sessions immediately.',
      'Secure, HttpOnly, SameSite cookies served only over TLS.',
      'Nonces/timestamps so captured requests can\'t be replayed.',
    ],
    takeaway: 'An address or a token is a claim, not proof. Verify both.',
  },
  parTime: 100,
};
