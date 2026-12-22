import type { PacketFields, PacketTemplate, TutorialStep } from '../../types/network';

export function fields(
  f: Pick<PacketFields, 'srcIp' | 'dstIp' | 'protocol' | 'transport' | 'info'> & Partial<PacketFields>,
): PacketFields {
  return {
    srcMac: '—',
    dstMac: '—',
    payload: '(no application payload)',
    size: 64,
    ttl: 64,
    ...f,
  };
}

export function tpl(t: PacketTemplate): PacketTemplate {
  return t;
}

export function pick<T>(arr: readonly T[]): T {
  return arr[Math.floor(Math.random() * arr.length)];
}

export function ephemeral(): number {
  return 49152 + Math.floor(Math.random() * 16000);
}

export function hex(bytes: number): string {
  const out: string[] = [];
  for (let i = 0; i < bytes; i++) {
    out.push(
      Math.floor(Math.random() * 256)
        .toString(16)
        .padStart(2, '0'),
    );
  }
  return out.join('');
}

/** Random ciphertext laid out like a hex dump. */
export function cipher(bytes = 32): string {
  const h = hex(bytes);
  const groups = h.match(/.{1,8}/g) ?? [];
  const lines: string[] = [];
  for (let i = 0; i < groups.length; i += 4) lines.push(groups.slice(i, i + 4).join(' '));
  return lines.join('\n');
}

export function txid(): string {
  return '0x' + hex(2);
}

/** Small factory for the tutorial-step shapes every mission uses. */
export const step = {
  observe(title: string, text: string, simple: string): TutorialStep {
    return { id: 'observe', title, text, simple, target: 'canvas', advance: { type: 'next' } };
  },
  inspectNormal(title: string, text: string, simple: string): TutorialStep {
    return {
      id: 'inspect-normal',
      title,
      text,
      simple,
      target: 'canvas',
      advance: { type: 'inspectKind', kinds: ['normal', 'encrypted'] },
    };
  },
  readInspector(title: string, text: string, simple: string): TutorialStep {
    return { id: 'read-inspector', title, text, simple, target: 'inspector', advance: { type: 'next' } };
  },
  launch(title: string, text: string, simple: string): TutorialStep {
    return { id: 'launch', title, text, simple, target: 'mentor', advance: { type: 'attack' } };
  },
  inspectAttack(title: string, text: string, simple: string): TutorialStep {
    return {
      id: 'inspect-attack',
      title,
      text,
      simple,
      target: 'canvas',
      advance: { type: 'inspectKind', kinds: ['malicious', 'suspicious'] },
    };
  },
  inspectTag(tag: string, title: string, text: string, simple: string): TutorialStep {
    return { id: 'inspect-tag-' + tag, title, text, simple, target: 'canvas', advance: { type: 'inspectTag', tag } };
  },
  inspectNode(nodeId: string, title: string, text: string, simple: string): TutorialStep {
    return { id: 'inspect-node-' + nodeId, title, text, simple, target: 'canvas', advance: { type: 'inspectNode', nodeId } };
  },
  feed(title: string, text: string, simple: string): TutorialStep {
    return { id: 'feed', title, text, simple, target: 'feed', advance: { type: 'next' } };
  },
  ready(title: string, text: string, simple: string): TutorialStep {
    return { id: 'ready', title, text, simple, target: 'console', advance: { type: 'next' } };
  },
};
