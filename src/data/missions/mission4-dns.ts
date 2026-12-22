import type { MissionConfig, PacketTemplate, SimContext, StreamSpec } from '../../types/network';
import { cipher, ephemeral, fields, step, tpl, txid } from './helpers';

const WS = '10.0.0.20';
const RESOLVER = '10.0.0.53';
const AUTH = '198.51.100.53';
const BANK = '198.51.100.10';
const FAKE = '203.0.113.66';

const isPoisoned = (ctx: SimContext) => (ctx.state.poisoned ?? 0) === 1;

function dnsQuery(ctx: SimContext): PacketTemplate {
  const id = txid();
  const sport = ephemeral();
  const poisoned = isPoisoned(ctx);
  const answerIp = poisoned ? FAKE : BANK;
  return tpl({
    kind: 'normal',
    legit: true,
    legitDesc: 'workstation DNS lookup for bank.local',
    fields: fields({
      srcIp: WS,
      dstIp: RESOLVER,
      srcMac: '3c:52:82:aa:10:20',
      dstMac: '00:1a:2b:3c:4d:01',
      protocol: 'DNS',
      transport: 'UDP',
      srcPort: sport,
      dstPort: 53,
      size: 74,
      payload: `Transaction ID: ${id}\nFlags: standard query, recursion desired\nQuestion: bank.local  type A  class IN`,
      info: `Standard query ${id} A bank.local`,
    }),
    explain: 'The workstation asks its DNS resolver: "What is the IP address of bank.local?" DNS normally uses UDP port 53.',
    simple: 'The computer asks the internet phone book: "What\'s the number for bank.local?"',
    reply: tpl({
      kind: poisoned ? 'malicious' : 'normal',
      legit: !poisoned,
      tags: poisoned ? ['poisoned-answer'] : ['dns-answer'],
      fields: fields({
        srcIp: RESOLVER,
        dstIp: WS,
        srcMac: '00:1a:2b:3c:4d:53',
        dstMac: '3c:52:82:aa:10:20',
        protocol: 'DNS',
        transport: 'UDP',
        srcPort: 53,
        dstPort: sport,
        size: 90,
        payload: `Transaction ID: ${id}\nFlags: response, no error\nAnswer: bank.local  A  ${answerIp}  TTL ${poisoned ? 86400 : 300}`,
        info: `Standard query response ${id} A bank.local → ${answerIp}`,
      }),
      explain: poisoned
        ? `The resolver answered from its poisoned cache: bank.local → ${FAKE}. That is not the bank\'s real address (${BANK}). Note the suspiciously long TTL of 86400s so the lie sticks for a day.`
        : `A healthy answer: bank.local → ${BANK}, the real bank server, with a normal 5-minute TTL.`,
      simple: poisoned
        ? 'The phone book now lists a fake number for the bank. Calls go to an impostor.'
        : 'The phone book gives the correct number for the bank.',
      danger: poisoned ? `A-record mismatch: expected ${BANK}, got ${FAKE}.` : undefined,
    }),
  });
}

function bankTraffic(ctx: SimContext): PacketTemplate {
  const poisoned = isPoisoned(ctx);
  if (poisoned) {
    return tpl({
      kind: 'suspicious',
      legit: true,
      legitDesc: 'workstation trying to reach the bank',
      tags: ['hijacked-session'],
      fields: fields({
        srcIp: WS,
        dstIp: FAKE,
        srcMac: '3c:52:82:aa:10:20',
        dstMac: '00:1a:2b:3c:4d:01',
        protocol: 'HTTP',
        transport: 'TCP',
        srcPort: ephemeral(),
        dstPort: 80,
        flags: 'PSH, ACK',
        size: 450,
        payload: 'POST /login HTTP/1.1\nHost: bank.local\n\naccount=88112&password=RiverStone7',
        info: 'POST /login  Host: bank.local (to WRONG IP)',
      }),
      explain: `The user typed bank.local correctly, but DNS sent them to ${FAKE}. The lookalike site serves a perfect copy of the login page and harvests the password.`,
      simple: 'The person dialed the right name but reached the impostor and gave away their password.',
      danger: `Destination ${FAKE} is not the bank. Credentials are going to the attacker.`,
      impact: { conf: 5 },
    });
  }
  return tpl({
    kind: 'encrypted',
    legit: true,
    legitDesc: 'workstation using online banking',
    fields: fields({
      srcIp: WS,
      dstIp: BANK,
      srcMac: '3c:52:82:aa:10:20',
      dstMac: '00:1a:2b:3c:4d:01',
      protocol: 'TLS 1.3',
      transport: 'TCP',
      srcPort: ephemeral(),
      dstPort: 443,
      flags: 'PSH, ACK',
      size: 610,
      payload: cipher(28),
      info: 'Application Data to bank.local (encrypted)',
    }),
    explain: `HTTPS session with the real bank at ${BANK}, the IP the resolver returned.`,
    simple: 'Talking safely with the real bank.',
  });
}

function forged(ctx: SimContext): PacketTemplate {
  const id = txid();
  const dnssec = ctx.has('dnssec');
  return tpl({
    kind: 'malicious',
    legit: false,
    tags: ['forged-dns'],
    blockAt: dnssec ? 'resolver' : undefined,
    blockReason: 'DNSSEC validation failed: answer has no valid RRSIG from the bank.local zone key — discarded',
    fields: fields({
      srcIp: AUTH,
      dstIp: RESOLVER,
      srcMac: '00:1a:2b:3c:4d:01',
      dstMac: '00:1a:2b:3c:4d:53',
      protocol: 'DNS',
      transport: 'UDP',
      srcPort: 53,
      dstPort: 33000 + Math.floor(Math.random() * 2000),
      size: 98,
      ttl: 49,
      payload: `Transaction ID: ${id} (guessed)\nFlags: response, authoritative\nAnswer: bank.local  A  ${FAKE}  TTL 86400\nRRSIG: (none)`,
      info: `Forged response ${id} A bank.local → ${FAKE}`,
    }),
    explain: `The attacker floods the resolver with fake answers, pretending to be the authoritative server (${AUTH}) and guessing the transaction ID. If one matches before the real answer arrives, the resolver caches the lie.`,
    simple: 'The impostor keeps calling the phone-book office pretending to be the bank, hoping one call gets the fake number written down.',
    danger: 'Spoofed source, guessed transaction ID, huge TTL, and no DNSSEC signature.',
  });
}

function upstream(ctx: SimContext): PacketTemplate {
  const dot = ctx.has('verified-resolver');
  return tpl({
    kind: dot ? 'encrypted' : 'normal',
    legit: true,
    legitDesc: 'resolver recursive query to the authoritative server',
    fields: fields({
      srcIp: RESOLVER,
      dstIp: AUTH,
      srcMac: '00:1a:2b:3c:4d:53',
      dstMac: '00:1a:2b:3c:4d:01',
      protocol: dot ? 'DNS-over-TLS' : 'DNS',
      transport: dot ? 'TCP' : 'UDP',
      srcPort: ephemeral(),
      dstPort: dot ? 853 : 53,
      size: dot ? 140 : 74,
      payload: dot ? cipher(20) : `Query ${txid()} A bank.local (recursion)`,
      info: dot ? 'Encrypted, authenticated recursive query (DoT :853)' : 'Recursive query A bank.local',
    }),
    explain: dot
      ? 'The resolver now forwards queries to a verified upstream over TLS (port 853). Off-path attackers can\'t inject answers into an authenticated TCP/TLS session.'
      : 'The resolver asks the authoritative server over plain UDP. Plain UDP answers are easy to spoof.',
    simple: dot ? 'The phone-book office now calls the bank on a verified, private line.' : 'The phone-book office calls around on an open line anyone can fake.',
  });
}

export const mission4: MissionConfig = {
  id: 4,
  title: 'DNS Spoofing & Cache Poisoning',
  subtitle: 'The right name, the wrong address.',
  osi: { layers: 'L7', label: 'Application — DNS infrastructure' },
  icon: 'globe',
  briefing: {
    normal:
      'Computers connect using IP addresses, but people type names. DNS translates names to addresses: the client asks its resolver, the resolver asks authoritative servers, then caches the A-record for its TTL so later lookups are fast.',
    analogy: 'DNS is the internet\'s phone book: you look up "bank" and get a number to dial.',
    exploit:
      'Classic DNS runs over UDP without authentication. An attacker races the real answer with forged responses. If one is accepted, the resolver caches bank.local → attacker IP, and every user is silently sent to a lookalike site.',
    simpleNormal: 'You look up a name in the phone book and it tells you which number to call.',
    simpleExploit: 'A trickster sneaks a fake number into the phone book, so everyone who looks up "bank" calls the trickster instead.',
    stakes: 'One poisoned cache entry redirects every user of that resolver: perfect for phishing and malware delivery.',
  },
  glossaryTerms: ['dns', 'a-record', 'resolver', 'ttl', 'dns-poisoning', 'dnssec', 'dot', 'udp'],
  topology: {
    nodes: [
      { id: 'ws', label: 'Workstation', type: 'workstation', x: 0.08, y: 0.5, ip: WS, mac: '3c:52:82:aa:10:20', role: 'Employee doing online banking', zone: 'lan' },
      { id: 'resolver', label: 'DNS Resolver', type: 'dns', x: 0.36, y: 0.2, ip: RESOLVER, mac: '00:1a:2b:3c:4d:53', role: 'Company caching DNS resolver', zone: 'internal', openPorts: [53] },
      { id: 'gw', label: 'Edge Router', type: 'router', x: 0.36, y: 0.6, ip: '10.0.0.1', mac: '00:1a:2b:3c:4d:01', role: 'Connects the office to the internet', zone: 'dmz' },
      { id: 'auth', label: 'Authoritative DNS', type: 'dns', x: 0.68, y: 0.12, ip: AUTH, mac: '00:50:56:00:00:53', role: 'Official name server for bank.local', zone: 'internet' },
      { id: 'bank', label: 'bank.local (real)', type: 'web', x: 0.9, y: 0.45, ip: BANK, mac: '00:50:56:00:00:10', role: 'The genuine bank website', zone: 'internet', openPorts: [443] },
      { id: 'fake', label: 'Lookalike Server', type: 'attacker', x: 0.72, y: 0.86, ip: FAKE, mac: '02:00:5e:10:00:66', role: 'Attacker server hosting a cloned bank login page', zone: 'internet' },
    ],
    links: [
      { from: 'ws', to: 'resolver' },
      { from: 'ws', to: 'gw' },
      { from: 'resolver', to: 'auth' },
      { from: 'gw', to: 'bank' },
      { from: 'gw', to: 'fake' },
      { from: 'fake', to: 'resolver', style: 'normal', label: 'spoofed answers' },
    ],
  },
  tutorial: [
    step.observe(
      'Name to number',
      'Before visiting bank.local, the Workstation asks the DNS Resolver for its IP. The resolver checks with the Authoritative DNS, caches the answer, and the Workstation connects to the real bank (cyan HTTPS packets).',
      'First the computer looks up the bank\'s number in the phone book, then it calls the bank.',
    ),
    step.inspectNormal(
      'Inspect a DNS lookup',
      'Click a green DNS packet between the Workstation and the Resolver (a query or its answer).',
      'Click a green dot between the computer and the phone book.',
    ),
    step.readInspector(
      'Read the A-record',
      `UDP port 53, a Transaction ID, and an answer like "bank.local A ${BANK} TTL 300". The resolver will remember that answer for 300 seconds. Remember this correct IP: ${BANK}.`,
      `The phone book says the bank's number is ${BANK}. Remember it!`,
    ),
    step.launch(
      'Launch cache poisoning',
      'Press the button. The Lookalike Server will flood the resolver with forged answers that guess the transaction ID.',
      'Press the button. The trickster starts calling the phone book office with fake numbers.',
    ),
    step.inspectAttack(
      'Catch a forged answer',
      'Red packets heading into the Resolver are forged DNS responses. Click one and compare the answer IP and TTL with the real one. Soon the workstation\'s banking traffic will bend toward the attacker.',
      'Click a red dot. It\'s a fake phone-book entry.',
    ),
    step.inspectNode(
      'resolver',
      'Open the DNS cache',
      `Click the DNS Resolver to view its cache. Once poisoned, bank.local points at ${FAKE} with a 24-hour TTL. Every user of this resolver is now sent to the fake site.`,
      'Click the phone book. The bank\'s entry now shows the trickster\'s number.',
    ),
    step.ready(
      'Your mission',
      'In defense mode: inspect the poisoned cache, enable DNSSEC validation so forged answers are rejected, switch to a verified upstream resolver (DNS-over-TLS), then flush the poisoned cache. Order matters: flush too early and it gets re-poisoned!',
      'Next: check the phone book, turn on signature checking, use a verified line, then erase the bad entry. If you erase before fixing the cause, the trickster just writes it back.',
    ),
  ],
  defenseIntro:
    'ALERT: Users report the bank site "looks a bit off". The DNS cache may be poisoned. Inspect the resolver, enable DNSSEC validation and a verified resolver, then flush the bad entry.',
  defenses: [
    {
      id: 'dnssec',
      label: 'Enable DNSSEC Validation',
      category: 'crypto',
      kind: 'toggle',
      correct: true,
      description: 'The resolver verifies cryptographic signatures (RRSIG) on DNS answers and discards anything not signed by the zone\'s key.',
      simple: 'Only accept phone-book entries that carry the bank\'s official signature.',
    },
    {
      id: 'verified-resolver',
      label: 'Switch to Verified Upstream (DoT)',
      category: 'network',
      kind: 'toggle',
      correct: true,
      description: 'Forward recursive queries over DNS-over-TLS (port 853) to a trusted, validating upstream.',
      simple: 'Look up numbers over a private, verified phone line.',
    },
    {
      id: 'flush',
      label: 'Flush DNS Cache',
      category: 'response',
      kind: 'action',
      correct: true,
      description: 'Erase all cached records so the next lookup fetches fresh answers.',
      simple: 'Erase the phone book so it gets re-written correctly.',
    },
    {
      id: 'block-dns',
      label: 'Block All DNS Traffic',
      category: 'firewall',
      kind: 'toggle',
      correct: false,
      description: 'Drop every packet to or from port 53.',
      simple: 'Rip the phone book out entirely.',
      collateral: {
        text: 'Without DNS nobody can resolve any name: email, websites and updates all break. The problem isn\'t DNS itself, it\'s unauthenticated answers. Turn this off and validate DNS instead.',
        healthPerSec: 4,
      },
    },
  ],
  objectives: [
    {
      id: 'inspect',
      text: 'Inspect the DNS Resolver\'s cache',
      hint1: 'Where are DNS answers remembered?',
      hint2: 'Click the DNS Resolver node and compare bank.local\'s A-record with the real IP 198.51.100.10.',
      check: (ctx) => ctx.inspectedNodes.has('resolver'),
    },
    {
      id: 'dnssec',
      text: 'Reject forged answers with DNSSEC',
      hint1: 'The forged answers have no cryptographic signature.',
      hint2: 'Switch on "Enable DNSSEC Validation".',
      check: (ctx) => ctx.has('dnssec'),
    },
    {
      id: 'dot',
      text: 'Use a verified upstream resolver',
      hint1: 'Plain UDP lookups are easy to spoof. Use an authenticated, encrypted channel.',
      hint2: 'Switch on "Switch to Verified Upstream (DoT)".',
      check: (ctx) => ctx.has('verified-resolver'),
    },
    {
      id: 'clean',
      text: 'Flush the poisoned record (cache must stay clean)',
      hint1: 'The bad entry stays until its TTL expires: 24 hours! Remove it, but only after the forged answers are being rejected.',
      hint2: 'After enabling DNSSEC, press "Flush DNS Cache".',
      check: (ctx) => ctx.has('flush') && !isPoisoned(ctx),
    },
  ],
  behavior: {
    initState: () => ({ poisoned: 0, poisonTimer: 0, warned: 0 }),
    update(ctx, dt) {
      if (!ctx.attackActive) return;
      if (ctx.has('dnssec')) {
        ctx.state.poisonTimer = 0;
        return;
      }
      if (!isPoisoned(ctx)) {
        ctx.state.poisonTimer += dt;
        if (ctx.state.poisonTimer > 3) {
          ctx.state.poisoned = 1;
          ctx.log(AUTH, RESOLVER, 'DNS', `Cache updated: bank.local A ${FAKE} TTL 86400`, 'malicious');
          if (ctx.mode === 'defense' && ctx.state.warned === 1) {
            ctx.say('The cache was re-poisoned! Flushing removes the bad record, but forged answers keep arriving until you validate them.', 'warn');
          }
        }
      }
    },
    onAction(ctx, id) {
      if (id === 'flush') {
        const was = isPoisoned(ctx);
        ctx.state.poisoned = 0;
        ctx.state.poisonTimer = 0;
        ctx.state.warned = 1;
        ctx.log(RESOLVER, RESOLVER, 'DNS', 'Cache flushed (all records removed)', 'neutralized');
        if (!ctx.has('dnssec')) {
          ctx.say('Cache flushed, but forged answers are still being accepted. It will be poisoned again within seconds unless DNSSEC is on.', 'warn');
        } else if (was) {
          ctx.say('Poisoned record removed, and DNSSEC will reject the forgeries from now on.', 'success');
        }
      }
    },
    streams(ctx) {
      const block = ctx.has('block-dns');
      const out: StreamSpec[] = [
        {
          id: 'dns',
          path: ['ws', 'resolver'],
          rate: 0.55,
          template: () => {
            const q = dnsQuery(ctx);
            return block ? { ...q, blockAt: 'resolver', blockReason: 'All DNS blocked', dropImpact: { health: 0.6 }, reply: undefined } : q;
          },
        },
        { id: 'upstream', path: ['resolver', 'auth'], rate: 0.3, template: () => upstream(ctx) },
        {
          id: 'bank',
          path: isPoisoned(ctx) ? ['ws', 'gw', 'fake'] : ['ws', 'gw', 'bank'],
          rate: 0.75,
          template: () => bankTraffic(ctx),
        },
      ];
      if (ctx.attackActive) out.push({ id: 'forged', path: ['fake', 'resolver'], rate: 1.4, template: () => forged(ctx) });
      return out;
    },
    links(ctx) {
      return isPoisoned(ctx) ? [{ from: 'ws', to: 'fake', style: 'hijack', label: 'redirected by DNS' }] : [];
    },
    nodeStatus(ctx, id) {
      if (id === 'resolver') return isPoisoned(ctx) ? 'attacked' : ctx.has('dnssec') ? 'protected' : 'healthy';
      if (id === 'ws') return isPoisoned(ctx) ? 'attacked' : 'healthy';
      if (id === 'auth') return ctx.has('verified-resolver') ? 'protected' : 'healthy';
      if (id === 'fake') return ctx.attackActive ? 'attacked' : 'neutral';
      return undefined;
    },
    nodeDetails(ctx, id) {
      if (id === 'resolver') {
        const p = isPoisoned(ctx);
        return [
          {
            title: 'DNS Cache',
            rows: [
              { key: 'bank.local  A', value: p ? `${FAKE}  (TTL 86400)` : `${BANK}  (TTL 300)`, flag: p ? 'bad' : 'good' },
              { key: 'www.bank.local  CNAME', value: 'bank.local' },
              { key: 'mail.corp.local  A', value: '10.0.0.25' },
              { key: 'updates.vendor.example  A', value: '192.0.2.40' },
            ],
            note: p ? `MISMATCH: the real bank.local is ${BANK}. This record is poisoned.` : 'Records match the authoritative zone.',
          },
          {
            title: 'Resolver Security',
            rows: [
              { key: 'DNSSEC validation', value: ctx.has('dnssec') ? 'ON (rejects unsigned/invalid)' : 'OFF', flag: ctx.has('dnssec') ? 'good' : 'warn' },
              { key: 'Upstream transport', value: ctx.has('verified-resolver') ? 'DNS-over-TLS :853 (verified)' : 'Plain UDP :53', flag: ctx.has('verified-resolver') ? 'good' : 'warn' },
              { key: 'Forged answers seen', value: ctx.attackActive ? 'Hundreds per minute' : 'None', flag: ctx.attackActive ? 'bad' : undefined },
            ],
          },
        ];
      }
      if (id === 'fake') {
        return [
          {
            title: 'Threat Intel',
            rows: [
              { key: 'Hosting', value: 'Cloned bank login page' },
              { key: 'TLS certificate', value: 'Self-signed (browser warning)', flag: 'bad' },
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
      scenario: 'Several employees typing the correct URL "payroll.corp.example" land on a page that looks right but has a certificate warning. Your resolver\'s cache shows payroll.corp.example → 203.0.113.9 with a TTL of 604800.',
      question: 'What is happening?',
      options: [
        'The payroll server moved and nobody told IT',
        'DNS cache poisoning is redirecting users to an attacker-controlled lookalike',
        'A SYN flood',
        'The users\' Wi-Fi is too weak',
      ],
      correctIndex: 1,
      explanation: 'Correct name, wrong IP, absurdly long TTL, cert warning: a poisoned resolver cache.',
    },
    {
      id: 'q2',
      scenario: 'You flushed the resolver cache, but ten seconds later the bad record is back.',
      question: 'What should you have done first?',
      options: [
        'Flush it again, faster',
        'Enable DNSSEC validation (and a verified upstream) so forged answers are rejected before flushing',
        'Reboot every workstation',
        'Block UDP port 53 for everyone',
      ],
      correctIndex: 1,
      explanation: 'Flushing cleans up the symptom. Validation fixes the cause. Fix the cause first or the attacker simply re-poisons the cache.',
    },
  ],
  summary: {
    redTeam: [
      'Races legitimate DNS answers with forged UDP responses.',
      'Guesses transaction IDs and sets huge TTLs so the lie persists.',
      'Hosts a lookalike site to harvest credentials from redirected users.',
    ],
    blueTeam: [
      'Inspect caches for A-records that don\'t match the authoritative zone.',
      'Enable DNSSEC validation to reject unsigned or forged answers.',
      'Use authenticated upstream transport (DoT/DoH) to a trusted resolver.',
      'Flush the poisoned cache after the root cause is fixed.',
    ],
    takeaway: 'Typing the right name isn\'t enough. The answer itself must be verified.',
  },
  parTime: 100,
};
