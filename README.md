# PacketGuard: Network Defense Academy

A fully guided, browser-based game that teaches beginners how network attacks work at the packet level, how to spot them in live traffic, and how to stop them. All attacks are safe, visual simulations. There is no real exploit code.

```bash
npm install
npm run dev      # play at http://localhost:5173
npm run build    # type-check + production build into dist/
```

## Gameplay

Each of the 8 campaign missions follows a 4-phase loop:

1. **Concept Briefing**: OSI layer, how normal traffic works (with an analogy), and what the attack exploits.
2. **Guided Walkthrough**: ARIA, the SOC instructor, guides you click by click: watch healthy traffic, freeze and inspect a packet, launch the attack in slow motion, and inspect node tables.
3. **Hands-On Defense**: the attack runs live against Network Health and Data Confidentiality meters. Apply the right countermeasures in the Defense Console and firewall rule builder. Wrong choices cause explained collateral damage instead of dead ends. Each objective has two hint levels.
4. **Debrief**: a 1–3 star rating (uptime, speed, zero false positives), a 2-question scenario quiz, and a Red Team vs. Blue Team card saved to your Field Manual.

Missions: Recon & Port Scanning · Sniffing · ARP Spoofing/MITM · DNS Cache Poisoning · SYN Flood · DDoS/Botnet · IP Spoofing & Session Hijacking · Worm & Lateral Movement (capstone). There is also a **SOC Sandbox** with an **Endless Wave** mode.

Progress, stars, unlocked glossary terms, the Field Manual, the mute setting and the Explain Simply setting persist in `localStorage`.

## Architecture

```
src/
  types/network.ts          Shared interfaces (nodes, links, packets, rules, missions, tutorial, quiz)
  engine/
    SimulationEngine.ts     Pure-TS simulation: spawning, routing, firewall evaluation, meters, objectives, scoring
    firewall.ts             CIDR/port/protocol rule matching (first match wins, default allow, stateful replies)
    audio.ts                Procedural Web Audio synth (no audio files)
    engineInstance.ts       Shared engine + useEngineVersion() hook (throttled useSyncExternalStore)
  data/
    missions.ts             Campaign index
    missions/*.ts           One data-driven MissionConfig per mission (topology, tutorial, defenses,
                            objectives, packet behaviors, node tables, quiz, summary)
    glossary.ts             65-term beginner dictionary linked to missions
  store/gameStore.ts        Zustand store (phase flow, UI state, persisted progress)
  components/               NetworkCanvas (HTML5 Canvas renderer), PacketInspector, NodeInspector,
                            DefenseConsole, TrafficFeed, MentorOverlay, AriaPanel, BriefingModal,
                            QuizModal, GlossaryDrawer, CampaignMap, TopBar, SandboxBar, OutcomeOverlay, Legend
```

The engine knows nothing about React. The canvas drives it with `engine.step(dt)` on every animation frame, and React panels re-render from throttled change notifications. Missions plug in through `MissionBehavior` hooks (`streams`, `update`, `onArrive`, `onAction`, `nodeStatus`, `nodeDetails`, `gauges`, `links`), so adding a mission is just adding a data file.
