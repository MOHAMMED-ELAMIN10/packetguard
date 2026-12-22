import type { MissionConfig, PacketTemplate, SimContext, StreamSpec } from '../../types/network';
import { cipher, ephemeral, fields, step, tpl } from './helpers';

const LAPTOP = '192.168.1.20';
const REMOTE = '192.168.1.31';
const SNIFFER = '192.168.1.66';
const PORTAL = '198.51.100.10';
const VPN = '198.51.100.5';

/** Is this particular login going out unencrypted? (TLS without HSTS still leaks the first plain-HTTP request sometimes.) */
function loginIsPlain(ctx: SimContext): boolean {
  if (!ctx.has('tls')) return true;
  if (ctx.has('hsts')) return false;
  ctx.state.loginCount = (ctx.state.loginCount ?? 0) + 1;
  return ctx.state.loginCount % 4 === 0;
}

function loginPacket(plain: boolean, captured: boolean): PacketTemplate {
  const sport = ephemeral();
  const base = plain
    ? fields({
        srcIp: LAPTOP,
        dstIp: PORTAL,
        srcMac: 'a4:83:e7:12:00:20',
        dstMac: '00:25:9c:aa:00:01',
        protocol: 'HTTP',
        transport: 'TCP',
        srcPort: sport,
        dstPort: 80,
        flags: 'PSH, ACK',
        size: 486,
        payload: 'POST /login HTTP/1.1\nHost: portal.example\nContent-Type: application/x-www-form-urlencoded\n\nuser=admin&pass=1234',
        info: 'POST /login (plaintext form)',
      })
    : fields({
        srcIp: LAPTOP,
        dstIp: PORTAL,
        srcMac: 'a4:83:e7:12:00:20',
        dstMac: '00:25:9c:aa:00:01',
        protocol: 'TLS 1.3',
        transport: 'TCP',
        srcPort: sport,
        dstPort: 443,
        flags: 'PSH, ACK',
        size: 517,
        payload: cipher(32),
        info: 'Application Data (encrypted login)',
      });

  if (!captured) {
    return tpl({
      kind: plain ? 'normal' : 'encrypted',
      legit: true,
      legitDesc: plain ? 'laptop logging in to the portal over HTTP :80' : 'laptop logging in over HTTPS :443',
      tags: [plain ? 'plain-login' : 'tls-login'],
      fields: base,
      explain: plain
        ? 'A login form sent over plain HTTP. Anyone who can see this packet can read the username and password in the payload.'
        : 'The same login, now wrapped in TLS. The payload is ciphertext: unreadable without the session keys.',
      simple: plain
        ? 'This message is a postcard: anyone who handles it can read the password written on it.'
        : 'The message is now in a locked box. People can see the box go by, but can\'t open it.',
      danger: plain ? 'Credentials in cleartext: user=admin&pass=1234 is visible to anyone on the shared Wi-Fi.' : undefined,
    });
  }
  return tpl({
    kind: plain ? 'malicious' : 'encrypted',
    legit: false,
    tags: ['capture', plain ? 'capture-plain' : 'capture-encrypted'],
    fields: { ...base, info: `[SNIFFED COPY] ${base.info}` },
    explain: plain
      ? 'The sniffer\'s copy of the login. On a shared network every device can hear every frame; the attacker just records them. Look at the payload: the password is right there.'
      : 'The sniffer still captures a copy, but it\'s only ciphertext. Without the TLS session keys the attacker learns nothing useful.',
    simple: plain
      ? 'The eavesdropper photocopied the postcard and can read the password.'
      : 'The eavesdropper photocopied a locked box. Useless to them.',
    danger: plain ? 'Password stolen in transit. The attacker can now log in as admin.' : undefined,
    impact: { conf: plain ? 2.6 : 0 },
  });
}

function mailPacket(vpn: boolean, captured: boolean): PacketTemplate {
  const base = vpn
    ? fields({
        srcIp: REMOTE,
        dstIp: VPN,
        srcMac: 'f0:18:98:44:00:31',
        dstMac: '00:25:9c:aa:00:01',
        protocol: 'IPsec ESP',
        transport: 'UDP',
        srcPort: 4500,
        dstPort: 4500,
        size: 612,
        payload: 'SPI=0x8f2a11c3 SEQ=' + Math.floor(Math.random() * 9000 + 1000) + '\n' + cipher(28),
        info: 'ESP tunnel packet (encrypted)',
      })
    : fields({
        srcIp: REMOTE,
        dstIp: PORTAL,
        srcMac: 'f0:18:98:44:00:31',
        dstMac: '00:25:9c:aa:00:01',
        protocol: 'IMAP',
        transport: 'TCP',
        srcPort: ephemeral(),
        dstPort: 143,
        flags: 'PSH, ACK',
        size: 98,
        payload: 'a001 LOGIN jsmith Summer2026!\na002 SELECT INBOX',
        info: 'IMAP LOGIN (plaintext)',
      });
  if (!captured) {
    return tpl({
      kind: vpn ? 'encrypted' : 'normal',
      legit: true,
      legitDesc: 'remote employee checking corporate email',
      tags: [vpn ? 'vpn' : 'plain-mail'],
      fields: base,
      explain: vpn
        ? 'The remote employee\'s traffic is now inside an IPsec VPN tunnel to the corporate VPN gateway. Everything inside the tunnel, including old plaintext protocols, is encrypted.'
        : 'Legacy IMAP email login without encryption. The username and password travel as readable text.',
      simple: vpn
        ? 'The employee\'s messages travel through a private, locked tunnel all the way to the office.'
        : 'An email login written on a postcard.',
      danger: vpn ? undefined : 'Plaintext email credentials on a shared network.',
    });
  }
  return tpl({
    kind: vpn ? 'encrypted' : 'malicious',
    legit: false,
    tags: ['capture', vpn ? 'capture-encrypted' : 'capture-plain'],
    fields: { ...base, info: `[SNIFFED COPY] ${base.info}` },
    explain: vpn
      ? 'Captured VPN traffic: the attacker only sees encrypted ESP packets headed to the VPN gateway.'
      : 'Captured email login. The attacker now has jsmith\'s mailbox password.',
    simple: vpn ? 'The eavesdropper got a copy, but it\'s gibberish.' : 'The eavesdropper read the email password.',
    danger: vpn ? undefined : 'Mailbox credentials stolen.',
    impact: { conf: vpn ? 0 : 2 },
  });
}

export const mission2: MissionConfig = {
  id: 2,
  title: 'Packet Sniffing & Eavesdropping',
  subtitle: 'Plaintext is a postcard. Seal it in an envelope.',
  osi: { layers: 'L2 / L7', label: 'Data Link (shared medium) & Application (plaintext)' },
  icon: 'ear',
  briefing: {
    normal:
      'On Wi-Fi and old hubs, every device shares the same medium. Frames are addressed to one MAC, but every radio in range can hear them. Applications like HTTP, FTP or IMAP send data as readable text unless they are wrapped in encryption such as TLS.',
    analogy: 'Sending plaintext over shared Wi-Fi is like shouting your password across a crowded café and hoping only the barista listens.',
    exploit:
      'A sniffer puts its network card in promiscuous/monitor mode and silently records every packet it hears. It never sends anything, so it is hard to detect. Any password sent in plaintext is captured.',
    simpleNormal: 'In a café, everyone\'s Wi-Fi messages fly through the same air. Many messages are written on postcards anyone can read.',
    simpleExploit: 'A snoop sits quietly and photocopies every postcard that passes by, looking for passwords.',
    stakes: 'Sniffing is invisible and passive. You can\'t stop someone from listening, so you make what they hear useless: encrypt.',
  },
  glossaryTerms: ['sniffing', 'plaintext', 'encryption', 'tls', 'https', 'hsts', 'vpn', 'mac-address', 'promiscuous-mode'],
  topology: {
    nodes: [
      { id: 'laptop', label: 'Your Laptop', type: 'laptop', x: 0.08, y: 0.25, ip: LAPTOP, mac: 'a4:83:e7:12:00:20', role: 'Logs in to the company portal from the café', zone: 'lan' },
      { id: 'remote', label: 'Remote Employee', type: 'laptop', x: 0.08, y: 0.72, ip: REMOTE, mac: 'f0:18:98:44:00:31', role: 'Reads corporate email from the café', zone: 'lan' },
      { id: 'sniffer', label: 'Sniffer', type: 'attacker', x: 0.3, y: 0.9, ip: SNIFFER, mac: '5c:e0:c5:66:66:66', role: 'Laptop in monitor mode at the next table', zone: 'lan' },
      { id: 'ap', label: 'Café Wi-Fi', type: 'ap', x: 0.32, y: 0.48, ip: '192.168.1.1', mac: '00:25:9c:aa:00:01', role: 'Open shared wireless access point', zone: 'lan' },
      { id: 'gw', label: 'ISP Router', type: 'router', x: 0.56, y: 0.48, ip: '100.64.0.1', mac: '00:25:9c:bb:00:01', role: 'Café uplink to the internet', zone: 'internet' },
      { id: 'vpn', label: 'Corp VPN Gateway', type: 'vpn', x: 0.74, y: 0.8, ip: VPN, mac: '00:50:56:00:00:05', role: 'Terminates encrypted employee tunnels', zone: 'dmz' },
      { id: 'portal', label: 'Login Portal', type: 'web', x: 0.91, y: 0.38, ip: PORTAL, mac: '00:50:56:00:00:10', role: 'Company web portal and mail server', zone: 'dmz', openPorts: [80, 143, 443] },
    ],
    links: [
      { from: 'laptop', to: 'ap' },
      { from: 'remote', to: 'ap' },
      { from: 'sniffer', to: 'ap', style: 'normal', label: 'listening' },
      { from: 'ap', to: 'gw' },
      { from: 'gw', to: 'portal' },
      { from: 'gw', to: 'vpn' },
      { from: 'vpn', to: 'portal' },
    ],
  },
  tutorial: [
    step.observe(
      'A café network',
      'Your laptop and a remote employee share the café Wi-Fi. Your laptop logs in to the company portal; the employee checks email. Green dots are plaintext traffic.',
      'Two people in a café are using the same Wi-Fi to reach their company. The green dots are their messages.',
    ),
    step.inspectNormal(
      'Read a login packet',
      'Click a green packet leaving Your Laptop to see what the login actually looks like on the wire.',
      'Click one of the green dots to read the message.',
    ),
    step.readInspector(
      'Look at the payload',
      'Protocol HTTP, Destination Port 80, and the payload contains user=admin&pass=1234 in plain text. Anyone who receives a copy of this frame can read it.',
      'The password is written in plain letters. Anyone who sees this message can read it.',
    ),
    step.launch(
      'Turn on the sniffer',
      'Press the button to let the attacker\'s laptop start capturing. Watch the Wi-Fi access point: copies of every packet will flow to the Sniffer.',
      'Press the button. The snoop at the next table starts photocopying every message.',
    ),
    step.inspectAttack(
      'Inspect a stolen copy',
      'Red dots flowing to the Sniffer are captured copies. Click one: the attacker sees exactly what you saw, including the password.',
      'Click a red dot going to the snoop. They can read your password too!',
    ),
    step.inspectNode(
      'sniffer',
      'Why is it hard to detect?',
      'Click the Sniffer. It sends nothing. It only listens, so firewalls and IDS rules that watch for bad packets never see it. Our defense must make captured data useless.',
      'Click the snoop. They never send any message, they only listen, so alarms don\'t catch them.',
    ),
    step.ready(
      'Your mission',
      'In defense mode: enforce HTTPS/TLS on the portal, turn on HSTS so browsers never fall back to HTTP, and route remote staff through the VPN. Then inspect a sniffed packet to verify it\'s ciphertext.',
      'Next you\'ll put every message in a locked box: turn on HTTPS, make it mandatory, and use a private tunnel. Then check that the snoop only sees gibberish.',
    ),
  ],
  defenseIntro:
    'ALERT: A sniffer on the café Wi-Fi is harvesting plaintext credentials. We can\'t kick it off a public network, so make what it hears useless: enforce TLS + HSTS on the portal and push remote staff through the VPN.',
  defenses: [
    {
      id: 'tls',
      label: 'Enforce HTTPS / TLS on Portal',
      category: 'crypto',
      kind: 'toggle',
      correct: true,
      description: 'Redirect all HTTP to HTTPS (port 443) and encrypt sessions with TLS 1.3.',
      simple: 'Put every website message inside a locked box.',
    },
    {
      id: 'hsts',
      label: 'Enable HSTS',
      category: 'crypto',
      kind: 'toggle',
      correct: true,
      description: 'HTTP Strict Transport Security tells browsers to always use HTTPS, so the first request is never sent in plaintext (prevents SSL-stripping).',
      simple: 'Teach browsers to never send a postcard again, not even once.',
    },
    {
      id: 'vpn',
      label: 'Route Remote Staff via VPN',
      category: 'crypto',
      kind: 'toggle',
      correct: true,
      description: 'Remote employees connect through an IPsec VPN tunnel to the corporate gateway; all inner traffic is encrypted.',
      simple: 'Give employees a private locked tunnel from the café to the office.',
    },
    {
      id: 'wifi-off',
      label: 'Turn Off the Café Wi-Fi',
      category: 'network',
      kind: 'toggle',
      correct: false,
      description: 'Disable the shared access point entirely.',
      simple: 'Switch off the Wi-Fi for everyone.',
      collateral: {
        text: 'Nobody can work now, and you don\'t even control the café\'s Wi-Fi in real life. You can\'t stop people listening on shared networks; you make what they hear unreadable. Turn this off and encrypt instead.',
        healthPerSec: 4,
      },
    },
  ],
  objectives: [
    {
      id: 'tls',
      text: 'Enforce HTTPS/TLS on the Login Portal',
      hint1: 'The login form is sent as readable text. Which protocol wraps HTTP in encryption?',
      hint2: 'Switch on "Enforce HTTPS / TLS on Portal".',
      check: (ctx) => ctx.has('tls'),
    },
    {
      id: 'hsts',
      text: 'Stop plaintext downgrades with HSTS',
      hint1: 'Even with HTTPS, some logins still leak: the browser\'s first request goes to http:// before the redirect.',
      hint2: 'Switch on "Enable HSTS".',
      check: (ctx) => ctx.has('hsts'),
    },
    {
      id: 'vpn',
      text: 'Protect the remote employee\'s email',
      hint1: 'The email client uses old plaintext IMAP. You can\'t rewrite the app today, but you can encrypt the whole path.',
      hint2: 'Switch on "Route Remote Staff via VPN".',
      check: (ctx) => ctx.has('vpn'),
    },
    {
      id: 'verify',
      text: 'Verify: inspect a sniffed packet that is now ciphertext',
      hint1: 'Trust, but verify. Click one of the copies flowing to the Sniffer after encryption is on.',
      hint2: 'Click a cyan dot traveling from the Café Wi-Fi to the Sniffer (or its row in the Traffic Feed marked [SNIFFED COPY]).',
      check: (ctx) => ctx.inspectedTags.has('capture-encrypted'),
    },
  ],
  behavior: {
    initState: () => ({ loginCount: 0 }),
    streams(ctx) {
      const off = ctx.has('wifi-off');
      const vpn = ctx.has('vpn');
      const out: StreamSpec[] = [];
      const offBlock = (t: PacketTemplate): PacketTemplate =>
        off ? { ...t, blockAt: 'ap', blockReason: 'Wi-Fi is switched off', dropImpact: { health: 0.5 } } : t;
      out.push({
        id: 'login',
        path: ['laptop', 'ap', 'gw', 'portal'],
        rate: 0.9,
        template: () => offBlock(loginPacket(loginIsPlain(ctx), false)),
      });
      out.push({
        id: 'mail',
        path: vpn ? ['remote', 'ap', 'gw', 'vpn', 'portal'] : ['remote', 'ap', 'gw', 'portal'],
        rate: 0.6,
        template: () => offBlock(mailPacket(vpn, false)),
      });
      if (ctx.attackActive && !off) {
        out.push({
          id: 'cap-login',
          path: ['ap', 'sniffer'],
          rate: 0.9,
          template: () => loginPacket(loginIsPlain(ctx), true),
        });
        out.push({
          id: 'cap-mail',
          path: ['ap', 'sniffer'],
          rate: 0.6,
          template: () => mailPacket(vpn, true),
        });
      }
      return out;
    },
    links(ctx) {
      return ctx.has('vpn') ? [{ from: 'remote', to: 'vpn', style: 'tunnel', label: 'IPsec tunnel' }] : [];
    },
    nodeStatus(ctx, id) {
      if (id === 'ap') return ctx.has('wifi-off') ? 'offline' : ctx.attackActive ? 'attacked' : 'healthy';
      if (id === 'laptop') return ctx.has('tls') && ctx.has('hsts') ? 'protected' : ctx.attackActive ? 'attacked' : 'healthy';
      if (id === 'remote') return ctx.has('vpn') ? 'protected' : ctx.attackActive ? 'attacked' : 'healthy';
      if (id === 'portal') return ctx.has('tls') ? 'protected' : 'healthy';
      if (id === 'vpn') return ctx.has('vpn') ? 'protected' : 'neutral';
      return undefined;
    },
    nodeDetails(ctx, id) {
      if (id === 'sniffer') {
        return [
          {
            title: 'Capture Session',
            rows: [
              { key: 'Interface mode', value: ctx.attackActive ? 'Monitor (promiscuous)' : 'Managed', flag: ctx.attackActive ? 'bad' : undefined },
              { key: 'Packets sent', value: '0 (passive listener)', flag: 'warn' },
              { key: 'Credentials harvested', value: ctx.has('tls') && ctx.has('hsts') && ctx.has('vpn') ? 'None readable' : 'admin:1234, jsmith:Summer2026!', flag: ctx.has('tls') && ctx.has('hsts') && ctx.has('vpn') ? 'good' : 'bad' },
            ],
            note: 'A passive sniffer never transmits, so traffic-based alarms can\'t see it. Encryption is the defense.',
          },
        ];
      }
      if (id === 'portal') {
        return [
          {
            title: 'Web Server Transport Settings',
            rows: [
              { key: 'HTTPS (TLS 1.3)', value: ctx.has('tls') ? 'Enforced, HTTP redirects to 443' : 'Disabled', flag: ctx.has('tls') ? 'good' : 'bad' },
              { key: 'HSTS header', value: ctx.has('hsts') ? 'max-age=31536000; includeSubDomains' : 'Not sent', flag: ctx.has('hsts') ? 'good' : 'warn' },
              { key: 'IMAP (143)', value: ctx.has('vpn') ? 'Reachable only through VPN' : 'Plaintext, exposed', flag: ctx.has('vpn') ? 'good' : 'bad' },
            ],
          },
        ];
      }
      if (id === 'ap') {
        return [
          {
            title: 'Wireless Network',
            rows: [
              { key: 'SSID', value: 'Cafe_Free_WiFi (open)' },
              { key: 'Encryption', value: 'None — shared medium', flag: 'bad' },
              { key: 'Clients', value: '3 (you, employee, unknown)' },
            ],
            note: 'Everything sent on an open network is broadcast to every radio in range.',
          },
        ];
      }
      return [];
    },
  },
  quiz: [
    {
      id: 'q1',
      scenario: 'You open a captured packet from a hotel Wi-Fi and the payload reads: POST /login … email=ana@corp.example&password=Sunset!9. The destination port is 80.',
      question: 'What is the core problem?',
      options: [
        'The server\'s port 80 is closed',
        'The login is sent in plaintext HTTP, so anyone sniffing the shared network can read it',
        'The packet\'s TTL is too low',
        'The hotel router is overloaded',
      ],
      correctIndex: 1,
      explanation: 'Port 80 + readable form fields = no encryption. On a shared medium, a passive sniffer captures it trivially.',
    },
    {
      id: 'q2',
      scenario: 'Your site now supports HTTPS, but a security review finds that users who type "portal.example" are briefly sent to http:// first, and an attacker could strip the redirect.',
      question: 'Which control fixes this?',
      options: ['A bigger firewall', 'HSTS, so browsers always go straight to HTTPS', 'Turning off Wi-Fi', 'Changing the server\'s IP address'],
      correctIndex: 1,
      explanation: 'HSTS tells the browser to never use plain HTTP for that site, closing the downgrade (SSL-strip) window.',
    },
  ],
  summary: {
    redTeam: [
      'Joins a shared network and switches the card to monitor/promiscuous mode.',
      'Passively records every frame and greps for passwords, cookies and tokens.',
      'Sends nothing, so traditional alarms rarely notice.',
    ],
    blueTeam: [
      'Encrypt in transit: HTTPS/TLS for web, TLS versions of mail protocols.',
      'HSTS to prevent plaintext downgrade / SSL stripping.',
      'VPN tunnels for staff on untrusted networks.',
      'Verify by inspecting traffic: payloads should be ciphertext.',
    ],
    takeaway: 'Assume someone is always listening. Encryption turns stolen packets into noise.',
  },
  parTime: 90,
};
