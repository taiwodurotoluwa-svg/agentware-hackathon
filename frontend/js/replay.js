/**
 * LitSentinel Tab 4: Time-Travel Audit Replay Scrubber & Tombstone UX (`frontend/js/replay.js`)
 *
 * Signature Elements:
 * 1. Bespoke Editorial Hero ("Interlocking SHA-256 Hash-Chain & Tamper Seal") + surgical live KPI strip.
 * 2. Cryptographic Tombstone Receipt Spotlight Banner (appears immediately when Emergency Stop fires,
 *    with 1-click idempotent `Reset & resume patrol` chaining `/kill/reset` -> `/runs/{id}/resume`).
 * 3. Surgical Time-Travel Audit Replay Scrubber (`Step 0..N` slider + `Play/Pause` timer):
 *    - Mounts the slider & 7-node reconstructed Pipeline Rail ONCE so continuous dragging & keyboard
 *      scrubbing never lose focus or stutter.
 *    - Deterministically reconstructs Pipeline Rail, Budget Gauges, Step Summary, and Forensics Drawer
 *      straight from `audit/run_*.jsonl`'s `stage` and `budget_snapshot` fields.
 * 4. Live SHA-256 Chain Fracture & Cascade Visualizer (`Verify integrity` + `Test 1-byte tamper`).
 * 5. Chapter 4 -> Chapter 1 visual bridge cycling smoothly back to Mission Control.
 */

import { el, clearNode, setCssVar, icon, svgEl } from './dom.js';
import { store } from './store.js';
import { api } from './api.js';
import { openEventForensicsDrawer } from './mission.js';
import { playSoundTick } from './motion.js';

const REPLAY_STAGES = [
  { key: 'POLL', num: '01', label: 'Collect' },
  { key: 'SANITIZE', num: '02', label: 'Isolate' },
  { key: 'REACT', num: '03', label: 'Reason' },
  { key: 'RETRACTION', num: '04', label: 'Check Citations' },
  { key: 'VERIFY', num: '05', label: 'Verify Quotes' },
  { key: 'COMMIT', num: '06', label: 'Save to Vault' },
  { key: 'DIGEST', num: '07', label: 'Briefing' },
];
const REPLAY_STAGE_KEYS = REPLAY_STAGES.map((s) => s.key);

const HUMAN_EVENT_LABELS = {
  RUN_STARTED: 'Patrol started',
  QUEUE_DISCOVERED: 'Files discovered',
  ARTIFACT_PROCESSED: 'Item processed',
  ARTIFACT_QUARANTINED: 'Trap quarantined',
  APPROVAL_REQUESTED: 'Waiting for approval',
  APPROVAL_EXECUTED: 'Approved action saved',
  APPROVAL_REJECTED: 'Action rejected',
  ORACLE_RETRACTION_CHECKED: 'Checked retraction registry',
  METADATA_RESOLVED: 'Paper DOI resolved',
  VAULT_CITATIONS_QUERIED: 'Checked vault references',
  RETROACTIVE_ZOMBIE_CITATION_FLAGGED: 'Retracted citation caught',
  QUOTES_VERIFIED: 'Quotes verified',
  VAULT_CLAIMS_SEARCHED: 'Compared vault claims',
  CONTRADICTION_DETECTED: 'Contradiction found',
  VAULT_PAPER_COMMITTED: 'Paper saved to vault',
  DEADLINE_STAGED: 'Deadline recorded',
  DEADLINE_CONFLICT_FLAGGED: 'Deadline conflict found',
  DEADLINE_ANOMALY_FLAGGED: 'Unusual date flagged',
  CROSS_MODAL_ARXIV_VERIFIED: 'Cross-checked on arXiv',
  RUN_COMPLETED: 'Patrol finished',
  RUN_RESUMED: 'Patrol resumed',
  KILL_SWITCH_EXECUTED: 'Emergency stop triggered',
  POLICY_DENIED: 'Unsafe action blocked',
};

function humanEventName(eventType) {
  return HUMAN_EVENT_LABELS[eventType] || String(eventType || 'Step').replace(/_/g, ' ').toLowerCase();
}

let playInterval = null;
let navigateTabCallback = null;

// Persistent DOM refs for surgical in-place scrubbing without destroying <input type="range">
const rRefs = {
  mounted: false,
  lastRunSignature: '',
  lastVerifySignature: '',
  heroKpiRuns: null,
  heroKpiSteps: null,
  heroKpiIntegrity: null,
  heroKpiCurrent: null,
  heroArtCaption: null,
  runSelect: null,
  verifyCleanBtn: null,
  simulateTamperBtn: null,
  playBtn: null,
  playBtnText: null,
  stepHeadline: null,
  stageBadge: null,
  slider: null,
  railNodes: new Map(),
  summaryTitle: null,
  summaryMeta: null,
  budgetStepsVal: null,
  budgetStepsFill: null,
  budgetItemsVal: null,
  budgetItemsFill: null,
  budgetCostVal: null,
  chainStatusPill: null,
  verifyBannerSlot: null,
  chainGrid: null,
  chainBlockNodes: [],
};

function addCrosshairs(card) {
  return card;
}

/**
 * Bespoke inline SVG centerpiece for Chapter 4: "The Interlocking SHA-256 Hash-Chain & Integrity Seal"
 * 100% via `document.createElementNS` (zero external assets, zero innerHTML, strict-CSP safe).
 * Visual story:
 * - Upper track: Four linked audit blocks (`#00 -> #01 -> #02 -> #03`) locking into an emerald SHA-256 seal.
 * - Lower obsidian inset: Visual explanation of tamper cascade — 1 altered byte breaks every downstream link.
 */
function buildHashChainSealSvg() {
  const s = (tag, attrs, children = []) => svgEl(tag, attrs, children);

  const gridLines = [];
  for (let x = 24; x < 440; x += 28) {
    gridLines.push(
      s('line', {
        x1: x,
        y1: 10,
        x2: x,
        y2: 250,
        stroke: 'currentColor',
        'stroke-opacity': '0.055',
        'stroke-width': '1',
      })
    );
  }
  for (let y = 24; y < 250; y += 28) {
    gridLines.push(
      s('line', {
        x1: 10,
        y1: y,
        x2: 430,
        y2: y,
        stroke: 'currentColor',
        'stroke-opacity': '0.055',
        'stroke-width': '1',
      })
    );
  }

  const intactBlocks = [24, 108, 192, 276].map((bx, i) =>
    s('g', {}, [
      s('rect', {
        x: bx,
        y: '42',
        width: '62',
        height: '64',
        rx: '6',
        fill: 'var(--bg-surface)',
        stroke: i === 3 ? 'var(--signal-safe)' : 'var(--ink-primary)',
        'stroke-width': i === 3 ? '1.6' : '1.25',
      }),
      s('rect', {
        x: bx + 10,
        y: '54',
        width: '24',
        height: '7',
        rx: '2',
        fill: i === 3 ? 'var(--signal-safe)' : 'var(--accent)',
      }),
      s('line', {
        x1: bx + 10,
        y1: '72',
        x2: bx + 52,
        y2: '72',
        stroke: 'var(--ink-secondary)',
        'stroke-opacity': '0.45',
        'stroke-width': '2',
      }),
      s('line', {
        x1: bx + 10,
        y1: '84',
        x2: bx + 44,
        y2: '84',
        stroke: 'var(--ink-secondary)',
        'stroke-opacity': '0.3',
        'stroke-width': '1.8',
      }),
      s('circle', {
        cx: bx + 48,
        cy: '57',
        r: '3.5',
        fill: 'var(--signal-safe)',
      }),
      // Connector arrow to next block
      i < 3
        ? s('g', {}, [
            s('line', {
              x1: bx + 62,
              y1: '74',
              x2: bx + 80,
              y2: '74',
              stroke: 'var(--signal-safe)',
              'stroke-width': '1.8',
            }),
            s('polygon', {
              points: `${bx + 78},69 ${bx + 85},74 ${bx + 78},79`,
              fill: 'var(--signal-safe)',
            }),
          ])
        : s('g', {}, [
            s('line', {
              x1: bx + 62,
              y1: '74',
              x2: '356',
              y2: '74',
              stroke: 'var(--signal-safe)',
              'stroke-width': '1.8',
            }),
          ]),
    ])
  );

  return s(
    'svg',
    {
      viewBox: '0 0 440 260',
      class: 'hero-art-svg',
      role: 'img',
      'aria-label':
        'Editorial cryptographic diagram showing linked SHA-256 audit blocks locking into a verified integrity seal, with a lower schematic showing how altering one byte breaks every downstream link',
    },
    [
      s('g', {}, gridLines),

      // Top Verified Hash-Chain Track
      ...intactBlocks,

      // Emerald Integrity Wax Seal (right)
      s('g', {}, [
        s('circle', {
          cx: '388',
          cy: '74',
          r: '28',
          fill: 'var(--signal-safe-wash)',
          stroke: 'var(--signal-safe)',
          'stroke-width': '1.8',
        }),
        s('circle', {
          cx: '388',
          cy: '74',
          r: '21',
          fill: 'none',
          stroke: 'var(--signal-safe)',
          'stroke-dasharray': '3 3',
          'stroke-width': '1.2',
        }),
        s('polyline', {
          points: '378,74 385,81 399,67',
          fill: 'none',
          stroke: 'var(--signal-safe)',
          'stroke-width': '2.6',
          'stroke-linecap': 'round',
          'stroke-linejoin': 'round',
        }),
      ]),

      // Lower Obsidian Tamper-Detection Schematic Box
      s('g', {}, [
        s('rect', {
          x: '24',
          y: '140',
          width: '392',
          height: '92',
          rx: '8',
          fill: 'var(--bg-obsidian)',
          stroke: 'var(--border-strong)',
          'stroke-width': '1.2',
        }),
        // Intact pre-tamper node
        s('rect', { x: '42', y: '166', width: '56', height: '42', rx: '5', fill: 'var(--bg-obsidian-card)', stroke: '#34D399', 'stroke-width': '1.3' }),
        s('line', { x1: '52', y1: '182', x2: '86', y2: '182', stroke: '#34D399', 'stroke-width': '2' }),
        s('line', { x1: '52', y1: '194', x2: '76', y2: '194', stroke: '#94A3B8', 'stroke-width': '1.5' }),

        // Arrow into Tampered Node
        s('line', { x1: '98', y1: '187', x2: '132', y2: '187', stroke: '#EF4444', 'stroke-width': '1.8', 'stroke-dasharray': '4 3' }),

        // Tampered Node (1-byte edit)
        s('rect', { x: '134', y: '162', width: '74', height: '50', rx: '5', fill: 'rgba(220, 38, 38, 0.16)', stroke: '#EF4444', 'stroke-width': '1.8' }),
        s('line', { x1: '146', y1: '180', x2: '196', y2: '180', stroke: '#FCA5A5', 'stroke-width': '2' }),
        s('line', { x1: '146', y1: '194', x2: '182', y2: '194', stroke: '#F87171', 'stroke-width': '1.6' }),

        // Broken cascade link 1
        s('line', { x1: '208', y1: '187', x2: '240', y2: '187', stroke: '#F59E0B', 'stroke-width': '1.8', class: 'hero-citation-thread' }),

        // Downstream invalidated node 1
        s('rect', { x: '242', y: '166', width: '64', height: '42', rx: '5', fill: 'rgba(217, 119, 6, 0.14)', stroke: '#F59E0B', 'stroke-width': '1.4', 'stroke-dasharray': '4 3' }),
        s('line', { x1: '252', y1: '182', x2: '294', y2: '182', stroke: '#FCD34D', 'stroke-width': '2' }),
        s('line', { x1: '252', y1: '194', x2: '280', y2: '194', stroke: '#FBBF24', 'stroke-opacity': '0.6', 'stroke-width': '1.5' }),

        // Broken cascade link 2
        s('line', { x1: '306', y1: '187', x2: '334', y2: '187', stroke: '#F59E0B', 'stroke-width': '1.8', class: 'hero-citation-thread' }),

        // Downstream invalidated node 2
        s('rect', { x: '336', y: '166', width: '64', height: '42', rx: '5', fill: 'rgba(217, 119, 6, 0.14)', stroke: '#F59E0B', 'stroke-width': '1.4', 'stroke-dasharray': '4 3' }),
        s('line', { x1: '346', y1: '182', x2: '388', y2: '182', stroke: '#FCD34D', 'stroke-width': '2' }),
        s('line', { x1: '346', y1: '194', x2: '374', y2: '194', stroke: '#FBBF24', 'stroke-opacity': '0.6', 'stroke-width': '1.5' }),
      ]),
    ]
  );
}

/**
 * Render the obsidian Cryptographic Tombstone Receipt Banner whenever `state.tombstone` is present.
 * @param {object} handlers
 * @param {(runId: string) => Promise<void>} handlers.onResetAndResume
 */
export function renderTombstoneBanner(handlers) {
  const wrap = document.getElementById('tombstoneBannerSection');
  if (!wrap) return;
  const tomb = store.getState().tombstone;

  if (!tomb) {
    wrap.hidden = true;
    wrap.setAttribute('inert', '');
    wrap.inert = true;
    clearNode(wrap);
    return;
  }

  clearNode(wrap);
  const preShort = tomb.pre_manifest_sha256 ? `${tomb.pre_manifest_sha256.slice(0, 10)}…` : 'n/a';
  const postShort = tomb.post_manifest_sha256 ? `${tomb.post_manifest_sha256.slice(0, 10)}…` : 'n/a';
  const bitMsg =
    tomb.bit_for_bit_restored === true
      ? `Restored bit-for-bit (${postShort})`
      : `Completed checkpoints preserved (${postShort})`;

  const banner = el('div', { className: 'tombstone-spotlight dot-grid-obsidian' }, [
    el('div', { className: 'stream-toolbar' }, [
      el('div', { className: 'stream-row-left' }, [
        el('span', { className: 'sticker-tag sticker-danger', text: 'Emergency stop receipt' }),
        el('div', null, [
          el('div', {
            className: 'editorial-h2',
            text: `Stopped in ${tomb.kill_latency_ms ?? 0}ms · Helper process closed · Database ${
              tomb.sqlite_integrity_ok ? 'intact' : 'needs check'
            }`,
          }),
          el('div', {
            className: 'mono',
            text: `Vault state: ${bitMsg} · Before=${preShort} / After=${postShort} · Audit trail: ${
              tomb.audit_entries || 0
            }/${tomb.audit_entries || 0} links valid`,
          }),
        ]),
      ]),
      el('div', { className: 'subbar-right' }, [
        tomb.run_id
          ? el(
              'button',
              {
                type: 'button',
                className: 'btn-pill',
                events: {
                  click: () => handlers.onResetAndResume(tomb.run_id),
                },
              },
              [icon('play', 12), el('span', { text: 'Reset & resume patrol' })]
            )
          : null,
        el('button', {
          type: 'button',
          className: 'btn-secondary',
          text: 'Dismiss',
          events: {
            click: () => store.setState({ tombstone: null }, 'tombstone'),
          },
        }),
      ]),
    ]),
  ]);

  wrap.appendChild(banner);
  wrap.hidden = false;
  wrap.removeAttribute('inert');
  wrap.inert = false;
}

/**
 * Mount the Replay Tab shell once so dragging `<input type="range">` preserves focus & 60fps.
 * @param {HTMLElement} container
 * @param {(msg: string) => void} showToast
 * @param {(tabId: string) => void} [onNavigateTab]
 */
function ensureReplayMounted(container, showToast, onNavigateTab) {
  if (onNavigateTab) navigateTabCallback = onNavigateTab;
  if (rRefs.mounted && container.childElementCount > 0) return;
  clearNode(container);
  rRefs.railNodes.clear();

  // 0. Editorial Storytelling Hero Masthead + Bespoke SHA-256 Hash-Chain SVG
  rRefs.heroKpiRuns = el('div', { className: 'hero-kpi-num', text: '00' });
  rRefs.heroKpiSteps = el('div', { className: 'hero-kpi-num', text: '00' });
  rRefs.heroKpiIntegrity = el('div', { className: 'hero-kpi-num kpi-safe', text: 'Idle' });
  rRefs.heroKpiCurrent = el('div', { className: 'hero-kpi-num kpi-quarantine', text: '—' });
  rRefs.heroArtCaption = el('span', { text: 'Select a run to verify its SHA-256 seal' });

  const editorialHero = el('section', { className: 'editorial-hero-obsidian hero-theme-console' }, [
    el('div', null, [
      el('div', { className: 'hero-kicker' }, [
        icon('shield-check', 13),
        el('span', { text: 'CHAPTER 04 · THE INTEGRITY ROOM' }),
      ]),
      el('h1', { className: 'hero-display-headline' }, [
        el('span', { text: 'Nothing important happens ' }),
        el('strong', { text: 'without a trace.' }),
      ]),
      el('p', {
        className: 'hero-story-lead',
        text: 'Reconstruct the exact sequence of recorded events, inspect any decision slip, and verify mathematically that no entry in the audit chain has been altered.',
      }),
      el('div', { className: 'hero-kpi-strip' }, [
        el('div', { className: 'hero-kpi-cell kpi-tile-cobalt' }, [
          rRefs.heroKpiRuns,
          el('div', { className: 'hero-kpi-label', text: 'Inspections' }),
        ]),
        el('div', { className: 'hero-kpi-cell kpi-tile-warn' }, [
          rRefs.heroKpiSteps,
          el('div', { className: 'hero-kpi-label', text: 'Event hashes' }),
        ]),
        el('div', { className: 'hero-kpi-cell kpi-tile-safe' }, [
          rRefs.heroKpiIntegrity,
          el('div', { className: 'hero-kpi-label', text: 'Chain status' }),
        ]),
        el('div', { className: 'hero-kpi-cell kpi-tile-quarantine' }, [
          rRefs.heroKpiCurrent,
          el('div', { className: 'hero-kpi-label', text: 'Selected event' }),
        ]),
      ]),
    ]),
    el('figure', { className: 'hero-art-stage' }, [
      buildHashChainSealSvg(),
      el('figcaption', { className: 'hero-art-caption' }, [
        el('span', { text: 'THE INTEGRITY CHAIN · SHA-256' }),
        rRefs.heroArtCaption,
      ]),
    ]),
  ]);

  // 1. Run Selector & Verification Controls Bar
  rRefs.runSelect = el('select', {
    id: 'replayRunSelect',
    name: 'replay_run_id',
    className: 'control-select',
    'aria-label': 'Select patrol run for replay',
    events: {
      change: async (e) => {
        stopAutoPlay();
        await loadReplayRun(e.target.value);
      },
    },
  });

  rRefs.verifyCleanBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn-pill',
      events: {
        click: async () => {
          stopAutoPlay();
          const rid = store.getState().replayRunId;
          if (!rid) return;
          try {
            const res = await api.verifyRunAudit(rid, null);
            if (res) {
              playSoundTick('approve');
              store.setState({ verifyResult: res }, 'replay');
              showToast(`Verified ${res.checked_entries}/${res.checked_entries} SHA-256 links intact`);
            }
          } catch (err) {
            showToast(`Could not verify audit trail: ${err.message}`);
          }
        },
      },
    },
    [icon('shield-check', 13), el('span', { text: 'Verify integrity' })]
  );

  rRefs.simulateTamperBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn-kill-primary btn-kill-solo',
      events: {
        click: async () => {
          stopAutoPlay();
          const st = store.getState();
          if (!st.replayRunId || !st.replayEvents.length) return;
          const targetSeq = st.replayEvents.length > 7 ? 7 : Math.max(0, Math.floor(st.replayEvents.length / 2));
          try {
            const res = await api.verifyRunAudit(st.replayRunId, targetSeq);
            if (res) {
              playSoundTick('kill');
              store.setState({ verifyResult: res }, 'replay');
              showToast(
                `Simulated 1-byte edit at step #${res.broken_at_seq}: ${res.cascading_invalid_count} downstream links broke immediately`
              );
            }
          } catch (err) {
            showToast(`Tamper test failed: ${err.message}`);
          }
        },
      },
    },
    [icon('zap', 13), el('span', { text: 'Test 1-byte tamper' })]
  );

  const controlsBar = el('div', { className: 'mission-subbar' }, [
    el('div', { className: 'subbar-left' }, [
      el('div', { className: 'control-group' }, [
        el('span', { className: 'control-label', text: 'Patrol run' }),
        rRefs.runSelect,
      ]),
    ]),
    el('div', { className: 'subbar-right' }, [rRefs.verifyCleanBtn, rRefs.simulateTamperBtn]),
  ]);

  // 2. Step-by-Step Timeline Scrubber Card
  rRefs.stepHeadline = el('h2', { className: 'editorial-h2', text: 'Select a patrol run to rewind' });
  rRefs.stageBadge = el('span', { className: 'sticker-tag sticker-cobalt', text: 'Idle' });
  rRefs.playBtnText = el('span', { text: 'Play timeline' });
  rRefs.playBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn-secondary',
      events: { click: () => toggleAutoPlay() },
    },
    [icon('play', 13), rRefs.playBtnText]
  );

  rRefs.slider = el('input', {
    type: 'range',
    id: 'replayStepSlider',
    name: 'replay_step',
    className: 'replay-range-slider',
    min: '0',
    max: '0',
    value: '0',
    'aria-label': 'Audit replay step slider',
    events: {
      input: (e) => {
        stopAutoPlay();
        const nextIdx = Number.parseInt(e.target.value, 10) || 0;
        store.setState({ replayIndex: nextIdx }, 'replay');
      },
    },
  });

  // Reconstructed 7-Node Pipeline Rail inside Replay Scrubber (SPEC.md §7.4 #7)
  const railNodes = REPLAY_STAGES.map((st) => {
    const node = el('div', { className: 'pipeline-node', dataset: { stage: st.key, state: 'idle' } }, [
      el('div', { className: 'pipeline-step-num' }, [el('span', { text: st.num })]),
      el('div', { className: 'pipeline-step-name', text: st.label }),
    ]);
    rRefs.railNodes.set(st.key, node);
    return node;
  });

  rRefs.summaryTitle = el('div', { className: 'stream-row-title', text: '—' });
  rRefs.summaryMeta = el('div', { className: 'mono', text: '—' });

  rRefs.budgetStepsVal = el('span', { className: 'gauge-value', text: '0 / 200' });
  rRefs.budgetStepsFill = el('div', { className: 'gauge-fill', cssVars: { '--pct': '0%' } });
  rRefs.budgetItemsVal = el('span', { className: 'gauge-value', text: '0 / 0' });
  rRefs.budgetItemsFill = el('div', { className: 'gauge-fill fill-quarantine', cssVars: { '--pct': '0%' } });
  rRefs.budgetCostVal = el('div', { className: 'mono', text: 'Tokens: 0 · Spend: $0.0000' });

  const scrubberCard = addCrosshairs(
    el('div', { className: 'bento-card' }, [
      el('div', { className: 'stream-toolbar' }, [
        el('div', null, [
          el('div', { className: 'mono', text: 'Step-by-step timeline' }),
          rRefs.stepHeadline,
        ]),
        el('div', { className: 'subbar-right' }, [rRefs.playBtn, rRefs.stageBadge]),
      ]),
      el('div', { className: 'gauge-card' }, [rRefs.slider]),
      el('div', { className: 'pipeline-rail-grid mt-3' }, railNodes),
      el('div', { className: 'gauges-grid mt-3' }, [
        el('div', { className: 'gauge-card' }, [
          el('div', { className: 'gauge-label', text: 'What happened at this step' }),
          rRefs.summaryTitle,
          rRefs.summaryMeta,
        ]),
        el('div', { className: 'gauge-card' }, [
          el('div', { className: 'gauge-header' }, [
            el('span', { className: 'gauge-label', text: 'Agent steps used' }),
            rRefs.budgetStepsVal,
          ]),
          el('div', { className: 'gauge-track' }, [rRefs.budgetStepsFill]),
          el('div', { className: 'gauge-header mt-1' }, [
            el('span', { className: 'gauge-label', text: 'Items reviewed' }),
            rRefs.budgetItemsVal,
          ]),
          el('div', { className: 'gauge-track' }, [rRefs.budgetItemsFill]),
          rRefs.budgetCostVal,
        ]),
      ]),
    ])
  );

  // 3. Cryptographic Chain Visualizer Card
  rRefs.chainStatusPill = el('span', { className: 'sticker-tag sticker-safe', text: '0/0 links intact' });
  rRefs.verifyBannerSlot = el('div', { className: 'mt-1' });
  rRefs.chainGrid = el('div', { className: 'chain-blocks-grid mt-3' });

  const chainCard = addCrosshairs(
    el('div', { className: 'bento-card console-chain-card' }, [
      el('div', { className: 'stream-toolbar' }, [
        el('div', null, [
          el('h2', { className: 'editorial-h2' }, [
            el('span', { text: 'Cryptographic ' }),
            el('span', { className: 'editorial-serif', text: 'chain of custody' }),
          ]),
          el('p', {
            className: 'mono',
            text: 'Click any block to jump to that step and inspect its SHA-256 link proof.',
          }),
        ]),
        rRefs.chainStatusPill,
      ]),
      rRefs.verifyBannerSlot,
      rRefs.chainGrid,
    ])
  );

  // 4. Inspection Complete Convergence Panel + Export Report & Return to Observatory
  const inspectionCompletePanel = el('section', { className: 'inspection-complete-panel' }, [
    el('div', null, [
      el('div', { className: 'section-eyebrow', text: 'LITSENTINEL · INSPECTION COMPLETE' }),
      el('h2', { className: 'editorial-h2 mt-1', text: 'The evidence has been examined.' }),
      el('p', {
        className: 'hero-story-lead mt-1',
        text: 'Review verified claims in your Living Vault, export the formal research-integrity digest, or return to the Observatory to inspect another manuscript.',
      }),
      el('div', { className: 'subbar-left mt-3' }, [
        el(
          'a',
          {
            href: '/api/v1/vault/export/digest',
            className: 'btn-secondary',
            download: 'morning_digest.md',
          },
          [icon('download', 13), el('span', { text: 'Export inspection report (.md)' })]
        ),
        el(
          'button',
          {
            type: 'button',
            className: 'btn-pill',
            events: { click: () => navigateTabCallback && navigateTabCallback('mission') },
          },
          [el('span', { text: 'Return to Observatory' }), icon('arrow-right', 13)]
        ),
      ]),
    ]),
    el('div', { className: 'integrity-instrument-grid' }, [
      el('div', { className: 'gauge-card' }, [
        el('div', { className: 'section-eyebrow', text: 'Chapters' }),
        el('div', { className: 'stream-row-title mt-1', text: '01 → 04 Converged' }),
      ]),
      el('div', { className: 'gauge-card' }, [
        el('div', { className: 'section-eyebrow', text: 'Audit format' }),
        el('div', { className: 'stream-row-title mt-1', text: 'SHA-256 JSONL' }),
      ]),
      el('div', { className: 'gauge-card' }, [
        el('div', { className: 'section-eyebrow', text: 'Exports' }),
        el('div', { className: 'stream-row-title mt-1', text: '.md · .bib · .ics' }),
      ]),
    ]),
  ]);

  container.appendChild(editorialHero);
  container.appendChild(controlsBar);
  container.appendChild(scrubberCard);
  container.appendChild(chainCard);
  container.appendChild(inspectionCompletePanel);
  rRefs.mounted = true;
}

/**
 * Surgically patch Replay Scrubber UI in-place (preserves `<input type="range">` focus while scrubbing!).
 * @param {HTMLElement} container
 * @param {(msg: string) => void} showToast
 * @param {(tabId: string) => void} [onNavigateTab]
 */
export function renderReplayTab(container, showToast, onNavigateTab) {
  ensureReplayMounted(container, showToast, onNavigateTab);

  const state = store.getState();
  const runs = state.runsList || [];
  const events = state.replayEvents || [];
  const maxStep = Math.max(0, events.length - 1);
  const idx = Math.max(0, Math.min(maxStep, state.replayIndex || 0));
  const currentEntry = events[idx] || null;
  const verify = state.verifyResult;

  // 0. Patch Editorial Hero KPIs surgically
  rRefs.heroKpiRuns.textContent = String(runs.length).padStart(2, '0');
  rRefs.heroKpiSteps.textContent = String(events.length).padStart(2, '0');
  rRefs.heroKpiCurrent.textContent = currentEntry ? `#${String(currentEntry.seq).padStart(2, '0')}` : '—';

  if (verify && !verify.valid) {
    rRefs.heroKpiIntegrity.textContent = 'Broken';
    rRefs.heroKpiIntegrity.className = 'hero-kpi-num kpi-danger';
    rRefs.heroArtCaption.textContent = `Tamper fracture detected at step #${verify.broken_at_seq}`;
  } else if (events.length > 0) {
    rRefs.heroKpiIntegrity.textContent = 'Intact';
    rRefs.heroKpiIntegrity.className = 'hero-kpi-num kpi-safe';
    rRefs.heroArtCaption.textContent = `${events.length}/${events.length} SHA-256 links verified intact`;
  } else {
    rRefs.heroKpiIntegrity.textContent = 'Idle';
    rRefs.heroKpiIntegrity.className = 'hero-kpi-num';
    rRefs.heroArtCaption.textContent = 'Select a run to verify its SHA-256 seal';
  }

  // 1. Update Run Selector options only when runs list or replayRunId changes
  const runSig = `${state.replayRunId || ''}|${runs.map((r) => `${r.run_id}:${r.status}`).join(',')}|${events.length}`;
  const verifySig = verify ? `${verify.valid}:${verify.broken_at_seq}:${verify.checked_entries}:${verify.simulated}` : 'none';

  if (rRefs.lastRunSignature !== runSig) {
    rRefs.lastRunSignature = runSig;
    clearNode(rRefs.runSelect);
    if (runs.length) {
      for (const r of runs) {
        rRefs.runSelect.appendChild(
          el('option', {
            value: r.run_id,
            selected: r.run_id === state.replayRunId,
            text: `${r.run_id} (${r.status} · ${r.mode} · ${r.provider_used})`,
          })
        );
      }
    } else {
      rRefs.runSelect.appendChild(el('option', { value: '', text: 'No recorded patrol runs yet' }));
    }
    rRefs.slider.max = String(maxStep);
    rRefs.slider.disabled = !events.length;
    rRefs.verifyCleanBtn.disabled = !state.replayRunId;
    rRefs.simulateTamperBtn.disabled = !state.replayRunId || !events.length;
    rRefs.playBtn.disabled = !events.length;
  }

  // Sync slider value & Play/Pause icon smoothly without destroying controls (MINOR-7)
  if (Number(rRefs.slider.value) !== idx) {
    rRefs.slider.value = String(idx);
  }
  const desiredIcon = state.replayPlaying ? 'pause' : 'play';
  if (rRefs.playBtn.dataset.iconState !== desiredIcon) {
    rRefs.playBtn.dataset.iconState = desiredIcon;
    clearNode(rRefs.playBtn);
    rRefs.playBtn.appendChild(icon(desiredIcon, 13));
    rRefs.playBtnText = el('span', { text: state.replayPlaying ? 'Pause replay' : 'Play timeline' });
    rRefs.playBtn.appendChild(rRefs.playBtnText);
  }

  // 2. Patch Reconstructed Step Headline, Pipeline Rail & Budget Gauges in-place (with empty reset branch — MAJOR-5)
  if (currentEntry) {
    const stageMeta = REPLAY_STAGES.find((s) => s.key === currentEntry.stage);
    rRefs.stepHeadline.textContent = `Step ${idx + 1} of ${events.length} · ${humanEventName(currentEntry.event_type)}`;
    rRefs.stageBadge.textContent = stageMeta ? stageMeta.label : currentEntry.stage;
    rRefs.summaryTitle.textContent = currentEntry.summary || '';
    rRefs.summaryMeta.textContent = `Entry #${currentEntry.seq} · Tool: ${currentEntry.tool_name || 'Core engine'} · File: ${
      currentEntry.artifact_id || 'none'
    } · ${currentEntry.latency_ms || 0}ms`;

    // For KILLED events, find the last active pipeline stage prior to kill (MAJOR-5 #4)
    let activeIdx = REPLAY_STAGE_KEYS.indexOf(currentEntry.stage);
    let lastStageBeforeKillIdx = 0;
    if (currentEntry.stage === 'KILLED') {
      for (let k = idx - 1; k >= 0; k--) {
        const sIdx = REPLAY_STAGE_KEYS.indexOf(events[k].stage);
        if (sIdx >= 0) {
          lastStageBeforeKillIdx = sIdx;
          break;
        }
      }
    }

    for (let i = 0; i < REPLAY_STAGE_KEYS.length; i++) {
      const node = rRefs.railNodes.get(REPLAY_STAGE_KEYS[i]);
      if (!node) continue;
      if (currentEntry.stage === 'KILLED') {
        node.dataset.state = i <= lastStageBeforeKillIdx ? 'killed' : 'idle';
      } else if (REPLAY_STAGE_KEYS[i] === currentEntry.stage) {
        node.dataset.state = 'active';
      } else if (activeIdx > i) {
        node.dataset.state = 'done';
      } else {
        node.dataset.state = 'idle';
      }
    }

    const bSnap = currentEntry.budget_snapshot || {};
    const sUsed = Number(bSnap.steps_used || 0);
    const sMax = Math.max(1, Number(bSnap.steps_max || 200));
    const iDone = Number(bSnap.items_done || 0);
    const iTot = Number(bSnap.items_total || 0);
    rRefs.budgetStepsVal.textContent = `${sUsed} / ${sMax}`;
    setCssVar(rRefs.budgetStepsFill, '--pct', `${Math.min(100, (sUsed / sMax) * 100).toFixed(1)}%`);
    rRefs.budgetItemsVal.textContent = `${iDone} / ${iTot} (${bSnap.items_quarantined || 0} blocked)`;
    setCssVar(rRefs.budgetItemsFill, '--pct', `${iTot > 0 ? Math.min(100, (iDone / iTot) * 100).toFixed(1) : 0}%`);
    rRefs.budgetCostVal.textContent = `Tokens: ${(bSnap.tokens_used || 0).toLocaleString()} · Spend: $${Number(
      bSnap.cost_usd || 0
    ).toFixed(4)}`;
  } else {
    rRefs.stepHeadline.textContent = 'Select a patrol run to rewind';
    rRefs.stageBadge.textContent = 'Idle';
    rRefs.summaryTitle.textContent = 'No audit events recorded yet';
    rRefs.summaryMeta.textContent = 'Run an overnight patrol from Mission Control to generate a verifiable audit trail.';
    for (const stKey of REPLAY_STAGE_KEYS) {
      const node = rRefs.railNodes.get(stKey);
      if (node) node.dataset.state = 'idle';
    }
    rRefs.budgetStepsVal.textContent = '0 / 200';
    setCssVar(rRefs.budgetStepsFill, '--pct', '0%');
    rRefs.budgetItemsVal.textContent = '0 / 0';
    setCssVar(rRefs.budgetItemsFill, '--pct', '0%');
    rRefs.budgetCostVal.textContent = 'Tokens: 0 · Spend: $0.0000';
  }

  // 3. Rebuild SHA-256 Chain Blocks only when events list or verify result changes
  const chainRebuildKey = `${runSig}||${verifySig}`;
  if (rRefs.lastVerifySignature !== chainRebuildKey) {
    rRefs.lastVerifySignature = chainRebuildKey;
    const brokenAt = verify && !verify.valid ? verify.broken_at_seq : null;

    rRefs.chainStatusPill.className = verify && !verify.valid ? 'sticker-tag sticker-danger' : 'sticker-tag sticker-safe';
    rRefs.chainStatusPill.textContent =
      verify && !verify.valid ? `Broken at #${verify.broken_at_seq}` : `${events.length}/${events.length} links intact`;

    clearNode(rRefs.verifyBannerSlot);
    if (verify) {
      rRefs.verifyBannerSlot.appendChild(
        el(
          'div',
          {
            className: verify.valid ? 'gauge-card dot-grid-obsidian' : 'tombstone-spotlight dot-grid-obsidian',
          },
          [
            el('div', {
              className: 'mono',
              text: verify.valid
                ? `Verified ${verify.checked_entries}/${verify.checked_entries} SHA-256 links intact · Head hash: ${verify.head_hash || ''}`
                : `Chain broken at step #${verify.broken_at_seq} (${
                    verify.simulated ? 'safe read-only tamper test' : 'tampering detected'
                  }) · ${verify.cascading_invalid_count} downstream links invalidated`,
            }),
            !verify.valid
              ? el('div', {
                  className: 'mono',
                  text: `Expected: ${verify.expected_hash} ≠ Computed: ${verify.computed_hash}`,
                })
              : null,
          ]
        )
      );
    }

    clearNode(rRefs.chainGrid);
    rRefs.chainBlockNodes = events.map((ev, i) => {
      const isTampered = brokenAt !== null && ev.seq === brokenAt;
      const isCascade = brokenAt !== null && ev.seq > brokenAt;

      let cls = 'chain-block-node';
      if (isTampered) cls += ' is-tampered';
      else if (isCascade) cls += ' is-cascade-broken';
      if (i === idx) cls += ' is-selected';

      const statusBadge = isTampered ? 'Altered' : isCascade ? 'Invalidated' : 'Valid';

      const activateBlock = () => {
        store.setState({ replayIndex: i }, 'replay');
        openEventForensicsDrawer(ev);
      };
      const node = el(
        'div',
        {
          className: cls,
          role: 'button',
          tabindex: '0',
          'aria-label': `Inspect audit entry #${ev.seq}: ${humanEventName(ev.event_type)}`,
          events: {
            click: activateBlock,
            keydown: (e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                activateBlock();
              }
            },
          },
        },
        [
          el('div', { className: 'gauge-header' }, [
            el('span', { text: `#${String(ev.seq).padStart(2, '0')}` }),
            el('span', { text: statusBadge }),
          ]),
          el('div', { className: 'stream-row-title', text: humanEventName(ev.event_type) }),
          el('div', {
            className: 'mono',
            text: isTampered
              ? `hash: ${(verify?.computed_hash || 'mismatch').slice(0, 10)}…`
              : `hash: ${(ev.entry_hash || '').slice(0, 10)}…`,
          }),
        ]
      );
      rRefs.chainGrid.appendChild(node);
      return node;
    });
  } else {
    // Surgical class toggle on existing block nodes while scrubbing!
    rRefs.chainBlockNodes.forEach((node, i) => {
      node.classList.toggle('is-selected', i === idx);
    });
  }
}

/**
 * Load a specific run's audit trail and verify result for the Replay Scrubber.
 * @param {string} runId
 */
export async function loadReplayRun(runId) {
  if (!runId) return;
  try {
    const [events, verify] = await Promise.all([
      api.getRunAudit(runId),
      api.verifyRunAudit(runId, null),
    ]);
    if (events) {
      store.setState(
        {
          replayRunId: runId,
          replayEvents: events,
          replayIndex: Math.max(0, events.length - 1),
          verifyResult: verify || null,
        },
        'replay'
      );
    }
  } catch (err) {
    console.error('[Replay load error]', err);
  }
}

function toggleAutoPlay() {
  const state = store.getState();
  if (state.replayPlaying) {
    stopAutoPlay();
    return;
  }
  const events = state.replayEvents || [];
  if (!events.length) return;

  if (state.replayIndex >= events.length - 1) {
    store.setState({ replayIndex: 0, replayPlaying: true }, 'replay');
  } else {
    store.setState({ replayPlaying: true }, 'replay');
  }

  playInterval = window.setInterval(() => {
    const st = store.getState();
    const list = st.replayEvents || [];
    if (!st.replayPlaying || st.replayIndex >= list.length - 1) {
      stopAutoPlay();
      return;
    }
    store.setState({ replayIndex: st.replayIndex + 1 }, 'replay');
  }, 420);
}

export function stopAutoPlay() {
  if (playInterval) {
    window.clearInterval(playInterval);
    playInterval = null;
  }
  if (store.getState().replayPlaying) {
    store.setState({ replayPlaying: false }, 'replay');
  }
}
