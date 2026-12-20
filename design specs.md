# SFF Design Specifications

Visual direction, tokens, and graphic treatment for **Somewhat Fucking Fast (SFF)** (`io.github.jrixalo.sff`).

---

## 1. Direction & Restraint

SFF blends **frosted glass** with a **warm, creamy, calm, hand-crafted** aesthetic — closer to ceramic keycaps, Japanese stationery, and editorial print than a sterile developer HUD:

- **Warm espresso ground:** matte roasted charcoal (`#120F0E` → `#211C19`), never cold blue-black or harsh `#000000`.
- **Frosted cream glass:** milky translucent cream washes (`#F7EFE2` at `2.5%–15%`), generous soft corners, delicate top-edge sheen, and subtle SVG matte paper grain (`feTurbulence` at `3.6%–4.5%` opacity) so surfaces feel tactile rather than plastic.
- **Dim Venetian-red accents:** muted warm brick/oxblood (`#7C2E2B`–`#CE665E`) used quietly for focal pills, active silk connectors, registration dots, and verified strokes.
- **Editorial pairing:** italic serif accents paired with clean sans-serif titles and calm lowercase monospace metadata.
- **Anti-patterns avoided:** cold CAD grids, neon red/cyan glow, purple/blue AI gradients, stock paper planes, lightning bolts, Wi-Fi arcs, rainbow `shields.io` badges, and rigid sharp-cornered boxes.

---

## 2. Color Tokens

| Token | Value | Role |
| :--- | :--- | :--- |
| `--bg-espresso` | `#120F0E` / `#161311` | Outer canvas, hero background, diagram backdrop |
| `--bg-warm-dark` | `#1B1714` / `#1C1815` | Peer pebbles, top gradient stop, nested tiles |
| `--bg-surface` | `#211C19` | Badge pills, 24×24 micro-icon housings |
| `--cream-hi` | `#FAF3E8` / `#FBF4E9` | Primary ceramic pill highlight, primary wordmark ink |
| `--cream-base` | `#F4ECDE` / `#F2E6D2` | Primary headings, glass wash tint, cream node accents |
| `--cream-oat` | `#D5C8B5` / `#CEC2B0` | Editorial subtitles, technical values |
| `--cream-taupe` | `#9E9283` / `#8A7F71` | Secondary captions, metadata lines |
| `--border-warm` | `#463C34` / `#473D35` | Soft hairline borders on badges & micro-icon tiles |
| `--red-deep` | `#7C2E2B` / `#6E2B28` | Deep pill tail, bottom-right rim anchor |
| `--red-base` | `#A8443F` / `#A34742` | Primary dim-red structural accent |
| `--red-signal` | `#BD564F` / `#C45C54` | Registration dots, active pills, checkmarks, beads |
| `--red-edge` | `#CE665E` / `#E3978F` | Warm highlight edge on active stage & focal capsules |
| `--glass-wash` | `rgba(247, 239, 226, 0.03–0.15)` | Frosted cream translucent panel wash |
| `--grain-overlay` | `feTurbulence` @ `3.6%–4.5%` | Subtle matte paper / frosted-glass tactile texture |

---

## 3. Frosted Surface Recipe

Every surface combines four gentle layers:

1. **Matte warm base:** roasted charcoal linear gradient (`#1B1714` → `#120F0E`).
2. **Diffused dual warmth:** soft top-left cream ambient glow (`#F2E5CF`, `12%–22%`) + restrained bottom-right Venetian-red warmth (`#B85049`, `22%–34%`).
3. **Frosted milk wash + rim:** translucent cream fill (`#F7EFE2`, `3%–15%`) with a `1–1.4 px` gradient rim fading from warm cream specular (`28%–42%`) to dim red (`26%–42%`).
4. **Tactile grain:** clipped `feTurbulence` noise tinted warm cream (`3.6%–4.5%` alpha) to eliminate flat digital banding.

---

## 4. Typography & Geometry

- **Display wordmark / stage titles:** `Inter`, system sans fallback (`600` weight — calm, never shouting).
- **Editorial / hand-crafted voice:** `Georgia`, `'Iowan Old Style'`, `'Noto Serif'`, `serif` — italic for taglines (`Somewhat Fucking Fast`), section headers (`How a file moves across the room`), badge keys (`protocol`, `stack`, `tests`, `license`), and stage indices (`01`–`04`).
- **Technical metadata:** lowercase monospace (`ui-monospace`, `SFMono-Regular`, `Menlo`, `Consolas`) for addresses, ports, paths, and badge values.
- **Corner Radius Scale:**
  - `7.5 px` — `24×24` micro-icon pebble tiles
  - `13.4 px` — `28 px` capsule status badges (full pill ends)
  - `18 px` — pipeline stage cards & peer pebbles
  - `22–24 px` — hero banner & pipeline outer frames
  - `58 px` — `256×256` app mark squircle

---

## 5. Mark & Icon Treatment

### Primary Mark (`assets/sff-mark.svg`, `256×256`)
- **Concept:** Three tactile, rounded ceramic/frosted packet pills tilted softly at **-10°** inside a warm espresso frosted squircle:
  - Top pill: warm cream (`#FAF3E8` → `#DDD0BC`) with soft top specular stroke.
  - Middle pill: translucent frosted milk glass (`15%` fill, `28%` rim).
  - Bottom pill: warm Venetian red (`#CC645E` → `#7C2E2B`) with a cream-ringed trailing bead (`#C45C54`).
- **Craft touches:** recessed frosted inner pane, curved top glass sheen, two quiet letterpress registration dots, and subtle matte grain.

### Micro-Icons (`assets/icons/*.svg`, `24×24`)
- **Housing:** soft `22×22 px` rounded pebble (`rx="7.5"`), `#211C19` fill, `#463C34` stroke.
- **Linework:** relaxed, rounded hand-inked feel (`stroke-width="1.35–1.6"`, `stroke-linecap="round"`, `stroke-linejoin="round"`).
- **Palette rule:** warm cream (`#EFE5D5`) primary linework + **one** dim Venetian-red (`#C45C54`) focal stroke/node per icon.

### Badges & Pipeline Schematic
- **Badges (`assets/badge-*.svg`):** full-pill frosted capsules (`28 px` tall, `rx="13.4"`), dim-red dot, italic serif key, subtle warm divider, bold lowercase mono value.
- **Transfer pipeline (`assets/architecture.svg`):** four calm frosted cards (`01 Discover` → `02 Trust & Pin` → `03 Stage & Verify` → `04 Atomic Commit`) linked by gentle curved paths and small bead markers instead of rigid arrows.

---

## 6. Asset Inventory

| File | Size | Purpose |
| :--- | :---: | :--- |
| `assets/hero-banner.svg` | `1280×360` | Warm frosted hero with mark, editorial wordmark, and curved peer-channel card |
| `assets/sff-mark.svg` | `256×256` | Standalone ceramic/frosted app mark (desktop & Flatpak icon source) |
| `assets/architecture.svg` | `1200×292` | Calm 4-stage Protocol v2.2 flow diagram |
| `assets/badge-protocol.svg` | `144×28` | Capsule badge (`protocol \| v2.2`) |
| `assets/badge-stack.svg` | `174×28` | Capsule badge (`stack \| rust + gtk4`) |
| `assets/badge-tests.svg` | `164×28` | Capsule badge (`tests \| 12/12 pass`) |
| `assets/badge-license.svg` | `174×28` | Capsule badge (`license \| apache-2.0`) |
| `assets/icons/*.svg` | `24×24` | 6 rounded pebble icons (`identity`, `peers`, `protocol`, `verify`, `share`, `diag`) |

---

## 7. Mapping to `sff-gui` (GTK4 / libadwaita, M3)

- Use libadwaita CSS variables aligned with the warm palette: `--window-bg-color: #161311`, `--card-bg-color: #211C19`, `--accent-bg-color: #A8443F`, `--accent-color: #D4726A`, `--window-fg-color: #F4ECDE`.
- Favor soft generous padding, `12–18 px` rounded cards, subtle warm hairline borders (`rgba(245, 235, 220, 0.12)`), and `tabular-nums` for live MB/s, ETA, and SHA-256/`BLAKE3` readouts.
- Avoid compositor-specific blur APIs (`wlr-layer-shell` or KDE-only blur) so the calm frosted aesthetic works identically across GNOME Mutter, KDE KWin, Hyprland, Sway, and X11.
