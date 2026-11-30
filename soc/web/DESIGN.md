# SOC console: design system

The console is an operations tool first. It reads like an enterprise security console: dense, precise, quiet until
something is wrong. Colour carries meaning; everything else is neutral.

## Principles
1. **Data before decoration.** No gradient text, no glow, no decorative illustration. Depth comes from elevation
   (surface steps, 1 px borders, soft shadows), not from effects.
2. **One accent.** Cobalt marks interaction only (active tab, focus, links). Decision colours mark decisions only.
3. **Every number has a unit, a condition and a source.** The Assurance view cites the result file for each figure.
4. **Plain words.** Labels name the thing an operator acts on ("Blocked", "Chain verified to #571"), not a slogan.

## Tokens
| Token | Dark | Light | Use |
|---|---|---|---|
| `--bg` | `#0b0e13` | `#f5f6f8` | page |
| `--s1` | `#11151c` | `#ffffff` | panel |
| `--s2` | `#161b24` | `#f8f9fb` | panel header band, table head, wells |
| `--s3` | `#1d2430` | `#eef1f5` | hover, selected row |
| `--line` | `#232b38` | `#e2e6ec` | borders, rules |
| `--fg` | `#e8ecf2` | `#0e1520` | primary text, numbers |
| `--fg2` | `#aeb7c4` | `#3c4655` | body text |
| `--fg3` | `#7a8596` | `#6b7686` | labels, captions |
| `--accent` | `#4d7cff` | `#2f5fe8` | interaction only |
| `--allow` | `#2bb387` | `#178a64` | ALLOW |
| `--monitor` | `#e0a336` | `#b77a0e` | ALLOW WITH MONITORING |
| `--stepup` | `#7c7ff7` | `#5557dd` | STEP-UP VALIDATION |
| `--block` | `#ef5a5f` | `#d23b41` | BLOCK, tamper, failure |

Elevation: L0 page; L1 panel = `--s1` + 1 px `--line` + `0 1px 2px rgb(0 0 0 / .25), 0 12px 32px -20px rgb(0 0 0 / .6)`;
L2 drawer = `--s1` + 1 px `--line` + `0 32px 80px -24px rgb(0 0 0 / .7)`.

Type: Mona Sans (UI, SIL OFL 1.1) and JetBrains Mono (data, SIL OFL 1.1), served from the binary.
Scale: 11 / 12 / 13 (base) / 15 / 20 / 28 / 40 px. Numbers use tabular figures. Radius: 6 (controls) / 10 (panels).
Spacing: 4 px grid.

Motion: 150–250 ms colour and opacity fades; new feed rows tint once. Everything stops under
`prefers-reduced-motion`.
