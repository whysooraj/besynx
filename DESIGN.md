# DESIGN SYSTEM SPECIFICATION: BeSynx

**Product Philosophy**: Privacy-First Peer-to-Peer Developer Infrastructure  
**Aesthetic Foundation**: Industrial Swiss Typography, Dark Slate Substrates, Cryptographic Integrity Indicators, Restrained Emerald/Cyan Sync Accents. Zero AI slop, zero purple gradient soup, zero fake latency metrics.

---

## 1. Visual Identity & Design Principles

### Core Principles
1. **Infrastructure Truth & Cryptographic Honesty**:
   - Every metric, state, and terminal output reflects actual daemon mechanics (`127.0.0.1:9098` loopback extension REST/WS listener, `0.0.0.0:9099` Noise_XX P2P TCP socket, UDP beacon `9097`, local SQLite WAL persistence).
   - No deceptive claims (e.g. no "0.0001ms latency", no "instant cloudless quantum mesh"). Latency states are grounded in local loopback IPC (~0.2–1.5ms) and LAN transport.
   - Distinct visual cryptographic indicators: Ed25519 identity fingerprints, Noise handshake state indicators, SHA-256 / BLAKE2s verification badges.

2. **Industrial Swiss Precision**:
   - Clean, highly legible, sans-serif typography (`Inter` / `Plus Jakarta Sans`) structured on a mathematical baseline grid paired with monospaced data density (`JetBrains Mono`).
   - Rigid layout hierarchy with crisp borders, structural dividers, and deliberate whitespace.
   - Purposeful iconography and data tables instead of decorative illustrations or generic 3D blobs.

3. **Subdued Dark Slate Palette**:
   - Deep slate backgrounds (`#090d12`, `#0e131b`) rather than pitch black or muddy purple.
   - Low-contrast boundary lines (`rgba(255, 255, 255, 0.08)`) with deliberate geometric radii (`4px`, `8px`, `12px`).
   - High information contrast: text hierarchy strictly divided into primary (`#f1f5f9`), secondary/muted (`#94a3b8`), and tertiary/dim (`#475569`).

4. **Restrained Functional Accents**:
   - **Emerald (`#10b981` / `#34d399`)**: Signifies confirmed integrity, local loopback health, verified Ed25519 signatures, and active SQLite synchronization.
   - **Cyan (`#06b6d4` / `#22d3ee`)**: Denotes active P2P TCP wire transport, discovery beacons, and peer pairing streams.
   - **Slate Neutral (`#64748b`)**: Controls inactive states, passive nodes, and structure.

---

## 2. Design Tokens

### 2.1 Color System

#### Backgrounds & Surfaces (Slate Substrate)
```css
--bg-root:            #080b0f; /* Core background canvas */
--bg-surface:         #0e131a; /* Structural cards, nav pills, panels */
--bg-surface-elevated:#141a24; /* Interactive viewports, input containers */
--bg-card:            #101620; /* Information containers, metrics cards */
--bg-card-hover:      #161e2b; /* Subtle hover state */
```

#### Borders & Outlines
```css
--border-subtle:      rgba(255, 255, 255, 0.06);
--border-default:     rgba(255, 255, 255, 0.10);
--border-highlight:   rgba(255, 255, 255, 0.18);
--border-accent-sync: rgba(16, 185, 129, 0.30);
--border-accent-p2p:  rgba(6, 182, 212, 0.30);
```

#### Typography Colors
```css
--text-primary:       #f8fafc; /* High contrast body & titles */
--text-secondary:     #94a3b8; /* Explanations, subtitles, logs */
--text-muted:         #64748b; /* Metadata, timestamps, passive hints */
--text-dim:           #475569; /* Inactive borders, placeholder text */
```

#### Cryptographic & Sync Accents
```css
--accent-emerald:       #10b981; /* Primary action, authenticated state */
--accent-emerald-hover: #059669;
--accent-emerald-subtle:rgba(16, 185, 129, 0.08);
--accent-emerald-border:rgba(16, 185, 129, 0.25);

--accent-cyan:          #06b6d4; /* P2P wire, beacon protocol, discovery */
--accent-cyan-hover:    #0891b2;
--accent-cyan-subtle:   rgba(6, 182, 212, 0.08);
--accent-cyan-border:   rgba(6, 182, 212, 0.25);
```

### 2.2 Typography Scale

- **Heading Display**: `Plus Jakarta Sans` or `Inter`, 700/800 weight, negative tracking (`-0.03em` to `-0.04em`).
- **Body / Interface**: `Plus Jakarta Sans` or `Inter`, 400/500/600 weight, tracking `-0.01em`, line-height `1.5` to `1.6`.
- **Code & Telemetry**: `JetBrains Mono`, `monospace`, 400/500/600 weight, strict tabular figures (`font-variant-numeric: tabular-nums`).

Scale:
- `text-xs`: `11px` / line-height `16px` (protocol tags, ports, timestamps)
- `text-sm`: `13px` / line-height `18px` (code snippets, card descriptions, labels)
- `text-base`: `15px` / line-height `24px` (body text, list items)
- `text-lg`: `18px` / line-height `26px` (section introductions)
- `text-xl`: `22px` / line-height `30px` (panel headers)
- `text-2xl`: `32px` / line-height `38px` (section headers)
- `text-3xl`: `46px` / line-height `52px` (hero title)

### 2.3 Spacing & Layout
- 4px baseline unit (`4px`, `8px`, `12px`, `16px`, `24px`, `32px`, `48px`, `64px`, `80px`).
- Max container width: `1140px` (padded with `24px` horizontal gutters).

### 2.4 Interactive States & Component Tokens
- **Buttons (Primary / Sync CTA)**:
  - Background: `var(--accent-emerald)`
  - Text: `#06120e` (high-contrast deep forest slate)
  - Hover: `var(--accent-emerald-hover)` with clean `translateY(-1px)`, no sloppy multi-color blur glows.
- **Buttons (Secondary / Outline)**:
  - Background: `var(--bg-surface-elevated)`
  - Border: `var(--border-default)`
  - Text: `var(--text-primary)`
  - Hover: Border `var(--border-highlight)`
- **Monospace Chips & Tags**:
  - Border: `1px solid var(--border-subtle)`
  - Background: `rgba(255, 255, 255, 0.04)`
  - Font: `JetBrains Mono`
- **Cryptographic Status Badges**:
  - `status-active`: Green pulse indicator (8px circle, ring opacity 0.3)
  - `status-p2p`: Cyan node indicator
  - `status-auth`: Cryptographic key tag with SHA-256 fingerprint abbreviation

---

## 3. Anti-Slop Audit & Guidelines

| Avoid (Generic AI / Marketing Slop) | Replace With (BeSynx Precision Standard) |
| :--- | :--- |
| Unrealistic latency claims ("0.00001ms instantaneous zero-latency sync") | Measured local benchmark bounds (e.g. "0.2ms loopback REST", "1.1ms SQLite WAL query") |
| Purple/pink gradient haze and fuzzy glowing glassmorphism | Solid dark slate substrates (`#0e131a`), 1px geometric borders (`rgba(255,255,255,0.08)`) |
| Stock 3D cubes, floating floating phones, or abstract cloud particles | Dual-device workstation inspector showing actual SQLite tab tables, browser tags, and handoff triggers |
| Fake feature claims ("blockchain sync", "cloud mesh with zero setup") | Architectural clarity: Local loopback extension daemon (`127.0.0.1:9098`), Noise_XX + Ed25519 LAN transport (`TCP 9099`) |
| Unclear browser support promises | Clear compatibility breakdown (Manifest V3 for Chrome/Brave/Arc, Gecko WebExtension for Firefox/Zen) |

---

## 4. UI Architecture & Screen Coverage

- **Web Portal (`site/index.html`)**: Interactive dual-device sync simulator, loopback daemon telemetry console, real P2P handshake visualizer, browser compatibility matrix.
- **Extension UI (`extension/options.html`)**: Industrial options panel for daemon bearer token authorization (`0600 besynx.token`), connection status, port binding configuration.
