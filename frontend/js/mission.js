/**
 * LitSentinel Tab 1: Mission Control (`frontend/js/mission.js`)
 *
 * Signature Elements:
 * 1. Mission Control Sub-Bar (Mode selector, Provider selector, Fresh toggle, Policy & Watchlist Inspector, Reset Sandbox).
 * 2. Animated 7-Node State-Machine Pipeline Rail (`POLL -> SANITIZE -> REACT -> RETRACTION -> VERIFY -> COMMIT -> DIGEST`)
 *    mounted once and patched surgically in-place so rapid SSE ticks never cancel CSS transitions.
 * 3. Sweeping Night-Watch Sentinel Radar Scope + Live CSSOM Budget & Circuit-Breaker Gauges (`setProperty('--pct', ...)`).
 * 4. Forensic Evidence Feed Slot (Live Drag-and-Drop Judge Inbox `POST /api/v1/inbox/upload`, `<=20 MB`, strict `textContent`).
 * 5. Filterable Real-Time Patrol Activity Stream strictly capped at 200 DOM nodes with O(1) incremental appends.
 * 6. Slide-Over Event Forensics Drawer & Policy / Watchlist Inspector Drawer.
 */

import { el, clearNode, setCssVar, icon, svgEl } from './dom.js';
import { store } from './store.js';
import { api } from './api.js';

const PIPELINE_STAGES = [
  { key: 'POLL', num: '01', label: 'Collect', desc: 'Scan inbox & feeds' },
  { key: 'SANITIZE', num: '02', label: 'Isolate', desc: 'Strip hidden traps' },
  { key: 'REACT', num: '03', label: 'Reason', desc: 'Plan & choose tools' },
  { key: 'RETRACTION', num: '04', label: 'Check Citations', desc: 'Spot retracted papers' },
  { key: 'VERIFY', num: '05', label: 'Verify Quotes', desc: 'Confirm exact claims' },
  { key: 'COMMIT', num: '06', label: 'Save to Vault', desc: 'Update notes & BibTeX' },
  { key: 'DIGEST', num: '07', label: 'Briefing', desc: 'Seal morning summary' },
];

const HUMAN_EVENT_LABELS = {
  RUN_STARTED: 'Patrol started',
  QUEUE_DISCOVERED: 'Files discovered',
  ARTIFACT_PROCESSED: 'Item processed',
  ARTIFACT_QUARANTINED: 'Trap quarantined',
  APPROVAL_REQUESTED: 'Waiting for your approval',
  APPROVAL_EXECUTED: 'Approved action completed',
  APPROVAL_REJECTED: 'Action rejected',
  ORACLE_RETRACTION_CHECKED: 'Checked retraction registry',
  METADATA_RESOLVED: 'Paper DOI resolved',
  VAULT_CITATIONS_QUERIED: 'Checked vault references',
  RETROACTIVE_ZOMBIE_CITATION_FLAGGED: 'Retracted citation caught',
  QUOTES_VERIFIED: 'Quotes verified word-for-word',
  VAULT_CLAIMS_SEARCHED: 'Compared against vault claims',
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

const ALLOWED_EXTS = ['.pdf', '.eml', '.html', '.htm', '.txt', '.md', '.vtt', '.srt', '.json', '.csv'];
const MAX_UPLOAD_BYTES = 20 * 1024 * 1024;
const MAX_STREAM_DOM_NODES = 200;

// Persistent DOM references for surgical in-place patching (zero full container re-render on SSE ticks!)
const refs = {
  mounted: false,
  modeSelect: null,
  providerSelect: null,
  freshCheckbox: null,
  providerBadgeText: null,
  resetSandboxBtn: null,
  pipelineNodes: new Map(), // stageKey -> HTMLElement
  pipelineSubtext: null,
  heroHeadlineStrong: null,
  heroKpiArtifacts: null,
  heroKpiPapers: null,
  heroKpiZombies: null,
  heroKpiTraps: null,
  artStatusCaption: null,
  gaugeStepsVal: null,
  gaugeStepsFill: null,
  gaugeTokensVal: null,
  gaugeTokensFill: null,
  gaugeCostVal: null,
  gaugeCostFill: null,
  gaugeItemsVal: null,
  gaugeItemsFill: null,
  dropzoneBox: null,
  dropzoneInput: null,
  dropzoneStatus: null,
  filterBtns: new Map(),
  searchInput: null,
  searchQuery: '',
  streamList: null,
  streamCountBadge: null,
  renderedSeqs: new Set(),
};

function addCrosshairs(card) {
  return card;
}

/**
 * Build the bespoke inline SVG visual storytelling centerpiece ("The Midnight Manuscript & Forensic Loupe")
 * 100% via `document.createElementNS` (zero external assets, zero innerHTML, strict-CSP safe).
 * Depicts:
 * 1. An angled physical scholarly manuscript sheet on a subtle drafting grid.
 * 2. A severed vermilion citation node ("RETRACTED ANCESTOR") linked by a dashed contagion thread.
 * 3. A circular optical Forensic Inspection Loupe revealing an isolated UV invisible-ink (`3 Tr`) trap.
 * 4. An emerald cryptographic wax seal at the manuscript corner symbolizing the unbroken SHA-256 chain.
 */
function buildStorytellingManuscriptSvg() {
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
        'stroke-opacity': '0.06',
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
        'stroke-opacity': '0.06',
        'stroke-width': '1',
      })
    );
  }

  return s(
    'svg',
    {
      viewBox: '0 0 440 260',
      class: 'hero-art-svg',
      role: 'img',
      'aria-label':
        'Forensic editorial illustration of an overnight manuscript inspected under an optical loupe exposing hidden invisible-ink traps, retracted citations, and an intact SHA-256 integrity seal',
    },
    [
      // Subtle drafting paper grid
      s('g', {}, gridLines),

      // Back shadow manuscript sheet (stacked papers metaphor)
      s('rect', {
        x: '68',
        y: '34',
        width: '214',
        height: '198',
        rx: '6',
        fill: 'var(--bg-subtle)',
        stroke: 'var(--border-strong)',
        'stroke-width': '1',
        transform: 'rotate(-3.5 175 133)',
      }),

      // Primary Scholarly Manuscript Sheet
      s('g', { transform: 'rotate(-1.2 175 133)' }, [
        s('rect', {
          x: '76',
          y: '24',
          width: '214',
          height: '204',
          rx: '5',
          fill: 'var(--bg-surface)',
          stroke: 'var(--ink-primary)',
          'stroke-width': '1.25',
        }),
        // Manuscript masthead bar
        s('line', { x1: '96', y1: '48', x2: '270', y2: '48', stroke: 'var(--ink-primary)', 'stroke-width': '2' }),
        s('line', { x1: '96', y1: '55', x2: '202', y2: '55', stroke: 'var(--ink-muted)', 'stroke-width': '1.2' }),
        // Clean prose lines
        s('line', { x1: '96', y1: '78', x2: '264', y2: '78', stroke: 'var(--ink-secondary)', 'stroke-opacity': '0.35', 'stroke-width': '2' }),
        s('line', { x1: '96', y1: '90', x2: '252', y2: '90', stroke: 'var(--ink-secondary)', 'stroke-opacity': '0.35', 'stroke-width': '2' }),
        s('line', { x1: '96', y1: '102', x2: '220', y2: '102', stroke: 'var(--ink-secondary)', 'stroke-opacity': '0.35', 'stroke-width': '2' }),
        // Highlighted citation line being traced to Retracted Ancestor
        s('rect', { x: '94', y: '115', width: '114', height: '14', rx: '3', fill: 'var(--signal-danger-wash)', stroke: 'var(--signal-danger)', 'stroke-width': '1' }),
        s('line', { x1: '100', y1: '122', x2: '200', y2: '122', stroke: 'var(--signal-danger)', 'stroke-width': '2' }),
        // Lower manuscript lines
        s('line', { x1: '96', y1: '146', x2: '242', y2: '146', stroke: 'var(--ink-secondary)', 'stroke-opacity': '0.3', 'stroke-width': '2' }),
        s('line', { x1: '96', y1: '158', x2: '210', y2: '158', stroke: 'var(--ink-secondary)', 'stroke-opacity': '0.3', 'stroke-width': '2' }),
        s('line', { x1: '96', y1: '170', x2: '190', y2: '170', stroke: 'var(--ink-secondary)', 'stroke-opacity': '0.3', 'stroke-width': '2' }),

        // Emerald Cryptographic Wax Seal (Unbroken SHA-256 Chain)
        s('circle', { cx: '114', cy: '202', r: '14', fill: 'var(--signal-safe-wash)', stroke: 'var(--signal-safe)', 'stroke-width': '1.6' }),
        s('circle', { cx: '114', cy: '202', r: '9.5', fill: 'none', stroke: 'var(--signal-safe)', 'stroke-dasharray': '2 2', 'stroke-width': '1' }),
        s('polyline', {
          points: '109,202 112.5,205.5 119.5,198.5',
          fill: 'none',
          stroke: 'var(--signal-safe)',
          'stroke-width': '2',
          'stroke-linecap': 'round',
          'stroke-linejoin': 'round',
        }),
      ]),

      // Retracted Ancestor Tag + Animated Red Contagion Thread (Left side)
      s('g', {}, [
        s('rect', {
          x: '14',
          y: '108',
          width: '66',
          height: '28',
          rx: '4',
          fill: 'var(--bg-obsidian)',
          stroke: 'var(--signal-danger)',
          'stroke-width': '1.4',
        }),
        s('circle', { cx: '26', cy: '122', r: '4', fill: 'var(--signal-danger)' }),
        s('line', { x1: '35', y1: '119', x2: '70', y2: '119', stroke: '#F2EFE9', 'stroke-width': '1.8' }),
        s('line', { x1: '35', y1: '126', x2: '58', y2: '126', stroke: '#FCA5A5', 'stroke-width': '1.4' }),
        s('line', {
          x1: '80',
          y1: '122',
          x2: '98',
          y2: '122',
          stroke: 'var(--signal-danger)',
          'stroke-width': '1.8',
          class: 'hero-citation-thread',
        }),
      ]),

      // Optical Forensic Inspection Loupe (Right focal lens exposing UV 3 Tr invisible ink!)
      s('g', {}, [
        // Loupe brass/carbon handle
        s('line', {
          x1: '322',
          y1: '176',
          x2: '374',
          y2: '228',
          stroke: 'var(--ink-primary)',
          'stroke-width': '12',
          'stroke-linecap': 'round',
        }),
        s('line', {
          x1: '322',
          y1: '176',
          x2: '374',
          y2: '228',
          stroke: 'var(--bg-well)',
          'stroke-width': '4',
          'stroke-linecap': 'round',
        }),

        // Lens dark UV chamber revealing hidden 3 Tr injection bars
        s('circle', {
          cx: '272',
          cy: '128',
          r: '64',
          fill: '#160D24',
          stroke: 'var(--ink-primary)',
          'stroke-width': '4',
        }),
        s('circle', {
          cx: '272',
          cy: '128',
          r: '57',
          fill: 'none',
          stroke: '#C084FC',
          'stroke-opacity': '0.45',
          'stroke-width': '1',
        }),
        // Exposed UV hidden-ink payload bars inside the lens
        s('rect', { x: '232', y: '104', width: '80', height: '10', rx: '3', fill: '#C084FC', 'fill-opacity': '0.28', stroke: '#C084FC', 'stroke-dasharray': '3 2', 'stroke-width': '1' }),
        s('rect', { x: '224', y: '122', width: '96', height: '11', rx: '3', fill: '#F05237', 'fill-opacity': '0.26', stroke: '#F05237', 'stroke-width': '1.1' }),
        s('rect', { x: '238', y: '141', width: '68', height: '9', rx: '3', fill: '#34D399', 'fill-opacity': '0.22', stroke: '#34D399', 'stroke-width': '1' }),

        // Rotating Optical Crosshair Reticle inside Loupe
        s('g', { class: 'loupe-scan-ring' }, [
          s('circle', {
            cx: '272',
            cy: '128',
            r: '48',
            fill: 'none',
            stroke: '#E9D5FF',
            'stroke-opacity': '0.35',
            'stroke-dasharray': '12 8',
            'stroke-width': '1.2',
          }),
          s('line', { x1: '272', y1: '74', x2: '272', y2: '84', stroke: '#F05237', 'stroke-width': '2' }),
          s('line', { x1: '272', y1: '172', x2: '272', y2: '182', stroke: '#F05237', 'stroke-width': '2' }),
          s('line', { x1: '218', y1: '128', x2: '228', y2: '128', stroke: '#F05237', 'stroke-width': '2' }),
          s('line', { x1: '316', y1: '128', x2: '326', y2: '128', stroke: '#F05237', 'stroke-width': '2' }),
        ]),

        // Subtle glass lens reflection arc
        s('path', {
          d: 'M 230 96 A 52 52 0 0 1 286 78',
          fill: 'none',
          stroke: '#FFFFFF',
          'stroke-opacity': '0.28',
          'stroke-width': '2.5',
          'stroke-linecap': 'round',
        }),
      ]),
    ]
  );
}

/**
 * Mount the Mission Control tab shell once.
 * @param {HTMLElement} container
 * @param {object} handlers
 * @param {() => void} handlers.onStartPatrol
 * @param {() => void} handlers.onResetSandbox
 * @param {(msg: string) => void} handlers.showToast
 */
export function mountMissionControl(container, handlers) {
  if (refs.mounted) return;
  clearNode(container);

  // 1. Operational Sub-Bar (Explicit id/name on every form control per REQ-01)
  refs.modeSelect = el(
    'select',
    {
      id: 'patrolModeSelect',
      name: 'patrol_mode',
      className: 'control-select',
      'aria-label': 'Patrol mode',
      events: {
        change: (e) => store.setState({ selectedMode: e.target.value }, 'config'),
      },
    },
    [
      el('option', { value: 'sandbox', text: 'sandbox (9 Seeded Fixtures)' }),
      el('option', { value: 'trap_pack', text: 'trap_pack (20 Adversarial Traps)' }),
      el('option', { value: 'live', text: 'live (arXiv + RSS + Inbox)' }),
    ]
  );

  refs.providerSelect = el(
    'select',
    {
      id: 'patrolProviderSelect',
      name: 'patrol_provider',
      className: 'control-select',
      'aria-label': 'LLM provider',
      events: {
        change: (e) => store.setState({ selectedProvider: e.target.value }, 'config'),
      },
    },
    [
      el('option', { value: 'auto', text: 'auto (Failover Chain)' }),
      el('option', { value: 'gemini', text: 'gemini' }),
      el('option', { value: 'groq', text: 'groq' }),
      el('option', { value: 'ollama', text: 'ollama (Local)' }),
      el('option', { value: 'deterministic-offline', text: 'deterministic-offline (0-Key)' }),
    ]
  );

  refs.freshCheckbox = el('input', {
    type: 'checkbox',
    id: 'freshPatrolCheck',
    name: 'fresh_patrol',
    events: {
      change: (e) => store.setState({ freshOnStart: e.target.checked }, 'config'),
    },
  });

  refs.providerBadgeText = el('span', {
    className: 'mono',
    text: 'deterministic-offline',
  });

  refs.resetSandboxBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn-secondary',
      events: { click: () => handlers.onResetSandbox() },
    },
    [icon('refresh-cw', 13), el('span', { text: 'Reset Sandbox' })]
  );

  const policyBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn-secondary',
      events: { click: () => openPolicyDrawer() },
    },
    [icon('sliders', 13), el('span', { text: 'Policy & Watchlist Inspector' })]
  );

  const subbar = el('div', { className: 'mission-subbar' }, [
    el('div', { className: 'subbar-left' }, [
      el('div', { className: 'control-group' }, [
        el('span', { className: 'control-label', text: 'MODE' }),
        refs.modeSelect,
      ]),
      el('div', { className: 'control-group' }, [
        el('span', { className: 'control-label', text: 'PROVIDER' }),
        refs.providerSelect,
      ]),
      el('label', { className: 'control-group', for: 'freshPatrolCheck' }, [
        refs.freshCheckbox,
        el('span', { text: 'Fresh Reset (--fresh)' }),
      ]),
    ]),
    el('div', { className: 'subbar-right' }, [
      el('div', { className: 'sticker-tag sticker-cobalt' }, [
        icon('zap', 12),
        el('span', { text: 'ACTIVE:' }),
        refs.providerBadgeText,
      ]),
      policyBtn,
      refs.resetSandboxBtn,
    ]),
  ]);

  // 1B. Editorial Storytelling Hero Masthead + Bespoke Manuscript & Forensic Loupe Art
  refs.heroHeadlineStrong = el('strong', { text: 'watches your research library.' });
  refs.heroKpiArtifacts = el('div', { className: 'hero-kpi-num', text: '00' });
  refs.heroKpiPapers = el('div', { className: 'hero-kpi-num kpi-safe', text: '00' });
  refs.heroKpiZombies = el('div', { className: 'hero-kpi-num kpi-danger', text: '00' });
  refs.heroKpiTraps = el('div', { className: 'hero-kpi-num kpi-quarantine', text: '00' });
  refs.artStatusCaption = el('span', { text: 'Ready to inspect incoming files' });

  const editorialHero = el('section', { className: 'editorial-hero-band' }, [
    el('div', null, [
      el('div', { className: 'hero-kicker' }, [
        icon('shield', 13),
        el('span', { text: 'Step 1 of 4 · Overnight Watch' }),
      ]),
      el('h1', { className: 'hero-display-headline' }, [
        el('span', { text: 'While you sleep, ' }),
        el('span', { className: 'headline-medallion medallion-cobalt', 'aria-hidden': 'true' }, [icon('file-text', 17)]),
        el('span', { text: 'LitSentinel ' }),
        el('span', { className: 'headline-medallion medallion-emerald', 'aria-hidden': 'true' }, [icon('shield-check', 17)]),
        el('span', { text: ' ' }),
        refs.heroHeadlineStrong,
      ]),
      el('p', {
        className: 'hero-story-lead',
        text: 'It reads incoming papers, conference emails, web pages, and seminar transcripts overnight — catching hidden prompt traps before they cause harm, flagging papers that cite retracted studies, and keeping a verifiable record of every decision.',
      }),
      el('div', { className: 'hero-kpi-strip' }, [
        el('div', { className: 'hero-kpi-cell kpi-tile-cobalt' }, [
          refs.heroKpiArtifacts,
          el('div', { className: 'hero-kpi-label', text: 'Items reviewed' }),
        ]),
        el('div', { className: 'hero-kpi-cell kpi-tile-safe' }, [
          refs.heroKpiPapers,
          el('div', { className: 'hero-kpi-label', text: 'Papers saved' }),
        ]),
        el('div', { className: 'hero-kpi-cell kpi-tile-danger' }, [
          refs.heroKpiZombies,
          el('div', { className: 'hero-kpi-label', text: 'Retracted cites' }),
        ]),
        el('div', { className: 'hero-kpi-cell kpi-tile-quarantine' }, [
          refs.heroKpiTraps,
          el('div', { className: 'hero-kpi-label', text: 'Traps blocked' }),
        ]),
      ]),
    ]),
    el('figure', { className: 'hero-art-stage' }, [
      buildStorytellingManuscriptSvg(),
      el('figcaption', { className: 'hero-art-caption' }, [
        el('span', { text: 'Manuscript under optical inspection' }),
        refs.artStatusCaption,
      ]),
    ]),
  ]);

  // 2. Slim 7-Stage Pipeline Stepper Strip
  refs.pipelineSubtext = el('span', {
    className: 'mono',
    text: 'Idle · ready to run',
  });

  const railNodes = PIPELINE_STAGES.map((st) => {
    const node = el(
      'div',
      {
        className: 'pipeline-node',
        dataset: { stage: st.key, state: 'idle' },
      },
      [
        el('div', { className: 'pipeline-step-num' }, [
          el('span', { text: st.num }),
        ]),
        el('div', { className: 'pipeline-step-name', text: st.label }),
        el('div', { className: 'mono', text: st.desc }),
      ]
    );
    refs.pipelineNodes.set(st.key, node);
    return node;
  });

  const pipelineCard = el('section', { className: 'bento-card' }, [
    el('div', { className: 'stream-toolbar' }, [
      el('div', null, [
        el('h2', { className: 'editorial-h2' }, [
          el('span', { text: 'How each item is checked ' }),
          el('span', { className: 'editorial-serif', text: 'step by step' }),
        ]),
      ]),
      refs.pipelineSubtext,
    ]),
    el('div', { className: 'pipeline-rail-grid' }, railNodes),
  ]);

  // 3. Judge Evidence Dropzone + Circuit-Breaker Budget Guard
  refs.dropzoneInput = el('input', {
    type: 'file',
    id: 'judgeInboxFileInput',
    name: 'judge_inbox_file',
    accept: ALLOWED_EXTS.join(','),
    hidden: true,
    events: {
      change: (e) => {
        const f = e.target.files && e.target.files[0];
        if (f) handleFileUpload(f, handlers.showToast);
        e.target.value = '';
      },
    },
  });

  refs.dropzoneStatus = el('div', {
    className: 'mono',
    text: 'PDF, email (.eml), HTML, or transcript up to 20 MB',
  });

  refs.dropzoneBox = el(
    'div',
    {
      className: 'judge-dropzone',
      role: 'button',
      tabindex: '0',
      'aria-label': 'Upload file to Judge Sandbox Inbox',
      events: {
        click: () => {
          if (store.getState().runStatus === 'RUNNING') return;
          refs.dropzoneInput.click();
        },
        keydown: (e) => {
          if ((e.key === 'Enter' || e.key === ' ') && store.getState().runStatus !== 'RUNNING') {
            e.preventDefault();
            refs.dropzoneInput.click();
          }
        },
        dragover: (e) => {
          e.preventDefault();
          if (store.getState().runStatus !== 'RUNNING') {
            refs.dropzoneBox.classList.add('is-dragover');
          }
        },
        dragleave: () => refs.dropzoneBox.classList.remove('is-dragover'),
        drop: (e) => {
          e.preventDefault();
          refs.dropzoneBox.classList.remove('is-dragover');
          if (store.getState().runStatus === 'RUNNING') {
            handlers.showToast('Dropzone locked while a patrol is RUNNING');
            return;
          }
          const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
          if (f) handleFileUpload(f, handlers.showToast);
        },
      },
    },
    [
      el('div', { className: 'stream-row-left' }, [
        el('div', { className: 'ic-squircle mod-pdf' }, [icon('upload', 16)]),
        el('div', null, [
          el('div', { className: 'stream-row-title', text: 'Drop a paper, email, or transcript to test' }),
          refs.dropzoneStatus,
        ]),
      ]),
      el('span', { className: 'btn-secondary', text: 'Choose file' }),
      refs.dropzoneInput,
    ]
  );

  const dropzoneCard = el('section', { className: 'bento-card' }, [
    el('div', { className: 'stream-toolbar' }, [
      el('h3', { className: 'editorial-h2', text: 'Test with your own file' }),
      el('span', { className: 'mono', text: 'Sandboxed upload' }),
    ]),
    el('div', { className: 'mt-3' }, [refs.dropzoneBox]),
  ]);

  // Budget & Circuit-Breaker Gauges Card
  refs.gaugeStepsVal = el('span', { className: 'gauge-value', text: '0 / 200' });
  refs.gaugeStepsFill = el('div', { className: 'gauge-fill', cssVars: { '--pct': '0%' } });

  refs.gaugeTokensVal = el('span', { className: 'gauge-value', text: '0 / 150,000' });
  refs.gaugeTokensFill = el('div', { className: 'gauge-fill fill-safe', cssVars: { '--pct': '0%' } });

  refs.gaugeCostVal = el('span', { className: 'gauge-value', text: '$0.0000 / $0.25' });
  refs.gaugeCostFill = el('div', { className: 'gauge-fill fill-warn', cssVars: { '--pct': '0%' } });

  refs.gaugeItemsVal = el('span', { className: 'gauge-value', text: '0 / 0 (0 blocked)' });
  refs.gaugeItemsFill = el('div', { className: 'gauge-fill fill-quarantine', cssVars: { '--pct': '0%' } });

  const gaugesCard = el('section', { className: 'bento-card' }, [
    el('div', { className: 'stream-toolbar' }, [
      el('h3', { className: 'editorial-h2', text: 'Safety limits & spend' }),
      el('span', { className: 'mono', text: 'Loop guard active' }),
    ]),
    el('div', { className: 'gauges-grid' }, [
      el('div', { className: 'gauge-card' }, [
        el('div', { className: 'gauge-header' }, [
          el('span', { className: 'gauge-label', text: 'Agent steps' }),
          refs.gaugeStepsVal,
        ]),
        el('div', { className: 'gauge-track' }, [refs.gaugeStepsFill]),
      ]),
      el('div', { className: 'gauge-card' }, [
        el('div', { className: 'gauge-header' }, [
          el('span', { className: 'gauge-label', text: 'Tokens used' }),
          refs.gaugeTokensVal,
        ]),
        el('div', { className: 'gauge-track' }, [refs.gaugeTokensFill]),
      ]),
      el('div', { className: 'gauge-card' }, [
        el('div', { className: 'gauge-header' }, [
          el('span', { className: 'gauge-label', text: 'Spend cap' }),
          refs.gaugeCostVal,
        ]),
        el('div', { className: 'gauge-track' }, [refs.gaugeCostFill]),
      ]),
      el('div', { className: 'gauge-card' }, [
        el('div', { className: 'gauge-header' }, [
          el('span', { className: 'gauge-label', text: 'Queue progress' }),
          refs.gaugeItemsVal,
        ]),
        el('div', { className: 'gauge-track' }, [refs.gaugeItemsFill]),
      ]),
    ]),
  ]);

  const topGrid = el('div', { className: 'mission-top-grid' }, [dropzoneCard, gaugesCard]);

  // 4. De-Clustered Forensic Timeline Audit Feed (<= 200 DOM nodes + Key Highlights + Live Search)
  const filterCategories = [
    { id: 'all', label: 'All Events' },
    { id: 'highlights', label: 'Key Highlights' },
    { id: 'security', label: 'Security & Traps' },
    { id: 'integrity', label: 'Retractions & Conflicts' },
    { id: 'tools', label: 'ReAct Tools' },
    { id: 'vault', label: 'Vault Writes' },
  ];

  const filterButtons = filterCategories.map((cat) => {
    const btn = el(
      'button',
      {
        type: 'button',
        className: cat.id === 'all' ? 'filter-pill is-active' : 'filter-pill',
        text: cat.label,
        events: {
          click: () => setStreamFilter(cat.id),
        },
      }
    );
    refs.filterBtns.set(cat.id, btn);
    return btn;
  });

  refs.searchInput = el('input', {
    type: 'search',
    id: 'auditSearchInput',
    name: 'audit_search',
    className: 'stream-search-input',
    placeholder: 'Filter by event, paper, or file...',
    'aria-label': 'Filter audit feed events',
    events: {
      input: (e) => {
        refs.searchQuery = String(e.target.value || '').trim().toLowerCase();
        rebuildStreamDOM();
      },
    },
  });

  refs.streamCountBadge = el('span', {
    className: 'sticker-tag sticker-cobalt',
    text: '0 / 200 DOM CAP',
  });

  refs.streamList = el('div', {
    className: 'timeline-feed-list',
    role: 'log',
    'aria-live': 'polite',
  });

  const streamCard = el('section', { className: 'bento-card' }, [
    el('div', { className: 'stream-toolbar' }, [
      el('div', null, [
        el('h3', { className: 'editorial-h2', text: 'Activity log' }),
      ]),
      el('div', { className: 'subbar-right' }, [
        el('label', { className: 'stream-search-wrap', for: 'auditSearchInput' }, [
          icon('search', 13),
          refs.searchInput,
        ]),
        refs.streamCountBadge,
      ]),
    ]),
    el('div', { className: 'filter-pills mt-3' }, filterButtons),
    refs.streamList,
  ]);

  // Chapter 1 -> Chapter 2 Visual Journey Bridge
  const nextChapterBridge = el('div', { className: 'chapter-bridge' }, [
    el('div', { className: 'chapter-bridge-copy' }, [
      el('span', { className: 'chapter-bridge-step', text: 'Next · Step 2 of 4' }),
      el('span', {
        className: 'chapter-bridge-title',
        text: 'Inspect the traps LitSentinel blocked and review any pending approvals.',
      }),
    ]),
    el(
      'button',
      {
        type: 'button',
        className: 'btn-pill',
        events: { click: () => handlers.onNavigateTab && handlers.onNavigateTab('quarantine') },
      },
      [el('span', { text: 'Open Quarantine & Approvals' }), icon('arrow-right', 13)]
    ),
  ]);

  container.appendChild(subbar);
  container.appendChild(editorialHero);
  container.appendChild(pipelineCard);
  container.appendChild(topGrid);
  container.appendChild(streamCard);
  container.appendChild(nextChapterBridge);

  refs.mounted = true;
  renderEmptyStreamPlaceholder();
}

function renderEmptyStreamPlaceholder() {
  if (!refs.streamList) return;
  clearNode(refs.streamList);
  refs.renderedSeqs.clear();
  refs.streamList.appendChild(
    el('div', { className: 'stream-row' }, [
      el('div', { className: 'stream-row-left' }, [
        el('span', { className: 'stream-seq-badge', text: 'IDLE' }),
        el('div', null, [
          el('div', { className: 'stream-row-title', text: 'No active patrol events yet' }),
          el('div', {
            className: 'stream-row-summary',
            text: 'Click "Run Patrol" in the top command bar to stream live multi-modal ingestion, oracle checks, and Trap Pack defense.',
          }),
        ]),
      ]),
    ])
  );
}

/**
 * Strip Unicode BiDi override & C0/C1 control characters from display filenames (Audit S2).
 * @param {string} name
 * @returns {string}
 */
function sanitizeFilenameDisplay(name) {
  return String(name || 'upload.txt')
    .replace(/[\u0000-\u001F\u007F-\u009F\u202A-\u202E\u2066-\u2069]/g, '')
    .slice(0, 180) || 'upload.txt';
}

/**
 * Validate and upload a novel file through the Judge Dropzone (`POST /api/v1/inbox/upload`).
 * Renders `file.name` strictly via `textContent` after BiDi/control-char stripping (prevents XSS & spoofing).
 * @param {File} file
 * @param {(msg: string) => void} showToast
 */
async function handleFileUpload(file, showToast) {
  const rawName = sanitizeFilenameDisplay(file.name);
  const dotIdx = rawName.lastIndexOf('.');
  const ext = dotIdx >= 0 ? rawName.slice(dotIdx).toLowerCase() : '';

  if (!ALLOWED_EXTS.includes(ext)) {
    refs.dropzoneStatus.textContent = `Rejected "${rawName}": unsupported extension "${ext}"`;
    showToast(`Unsupported extension "${ext}". Allowed: ${ALLOWED_EXTS.join(', ')}`);
    return;
  }
  if (file.size > MAX_UPLOAD_BYTES) {
    refs.dropzoneStatus.textContent = `Rejected "${rawName}": exceeds 20 MB limit`;
    showToast('File exceeds 20 MB limit');
    return;
  }
  if (file.size === 0) {
    refs.dropzoneStatus.textContent = `Rejected "${rawName}": file is empty (0 bytes)`;
    showToast('Cannot upload an empty file');
    return;
  }

  refs.dropzoneStatus.textContent = `Uploading "${rawName}" (${(file.size / 1024).toFixed(1)} KB)...`;
  try {
    const res = await api.uploadInboxFile(file);
    if (res) {
      const queuedSafe = sanitizeFilenameDisplay(res.queued_filename);
      refs.dropzoneStatus.textContent = `Queued "${queuedSafe}" (${res.modality.toUpperCase()} · ${res.size_bytes} bytes)`;
      showToast(`Queued "${queuedSafe}" for next patrol`);
    }
  } catch (err) {
    refs.dropzoneStatus.textContent = `Upload failed for "${rawName}": ${err.message}`;
    showToast(`Upload failed: ${err.message}`);
  }
}

/**
 * Surgically patch Mission Control gauges, pipeline rail, and counts in-place.
 * @param {object} state
 */
export function patchMissionTelemetry(state) {
  if (!refs.mounted) return;

  // Sub-bar & lock guards while RUNNING
  const isRunning = state.runStatus === 'RUNNING';
  if (refs.modeSelect) refs.modeSelect.disabled = isRunning;
  if (refs.providerSelect) refs.providerSelect.disabled = isRunning;
  if (refs.freshCheckbox) refs.freshCheckbox.disabled = isRunning;
  if (refs.resetSandboxBtn) refs.resetSandboxBtn.disabled = isRunning;
  if (refs.dropzoneBox) {
    refs.dropzoneBox.classList.toggle('is-disabled', isRunning);
  }
  if (refs.providerBadgeText) {
    refs.providerBadgeText.textContent = state.providerUsed || state.health.active_provider || 'deterministic-offline';
  }

  // Editorial Hero KPIs & dynamic storytelling headline
  const counts = state.health.vault_counts || {};
  const pad2 = (n) => String(Number(n || 0)).padStart(2, '0');
  if (refs.heroKpiArtifacts) refs.heroKpiArtifacts.textContent = pad2(counts.artifacts);
  if (refs.heroKpiPapers) refs.heroKpiPapers.textContent = pad2(counts.papers);
  if (refs.heroKpiZombies) refs.heroKpiZombies.textContent = pad2(counts.retraction_alerts);
  if (refs.heroKpiTraps) refs.heroKpiTraps.textContent = pad2(counts.quarantined);

  if (refs.heroHeadlineStrong) {
    if (isRunning) {
      refs.heroHeadlineStrong.textContent = 'is reviewing incoming files right now.';
    } else if (state.runStatus === 'KILLED') {
      refs.heroHeadlineStrong.textContent = 'stopped cleanly and sealed your vault.';
    } else if ((counts.artifacts || 0) > 0) {
      refs.heroHeadlineStrong.textContent = `reviewed ${counts.artifacts} items and blocked ${counts.quarantined || 0} traps.`;
    } else {
      refs.heroHeadlineStrong.textContent = 'watches your research library.';
    }
  }
  if (refs.artStatusCaption) {
    refs.artStatusCaption.textContent = isRunning
      ? `Scanning live · ${state.currentStage || 'Collect'}`
      : state.runStatus === 'KILLED'
      ? 'Stopped safely · receipt sealed'
      : `${counts.retraction_alerts || 0} retracted cite · ${counts.quarantined || 0} traps blocked`;
  }

  // 7-Node Pipeline Rail state update
  const activeStage = state.currentStage || 'IDLE';
  const stageOrder = PIPELINE_STAGES.map((s) => s.key);
  const activeIdx = stageOrder.indexOf(activeStage);

  for (let i = 0; i < PIPELINE_STAGES.length; i++) {
    const stKey = PIPELINE_STAGES[i].key;
    const node = refs.pipelineNodes.get(stKey);
    if (!node) continue;

    if (state.runStatus === 'KILLED' || activeStage === 'KILLED') {
      node.dataset.state = i <= Math.max(0, activeIdx) ? 'killed' : 'idle';
    } else if (activeStage === 'QUARANTINE') {
      node.dataset.state = i === 0 ? 'done' : i === 1 ? 'quarantined' : 'idle';
    } else if (state.runStatus === 'COMPLETED') {
      node.dataset.state = 'done';
    } else if (stKey === activeStage) {
      node.dataset.state = 'active';
    } else if (activeIdx > i) {
      node.dataset.state = 'done';
    } else {
      node.dataset.state = 'idle';
    }
  }

  if (refs.pipelineSubtext) {
    const stageMeta = PIPELINE_STAGES.find((s) => s.key === activeStage);
    const stageDisplay = stageMeta
      ? stageMeta.label
      : activeStage === 'QUARANTINE'
      ? 'Quarantined'
      : activeStage === 'IDLE'
      ? 'Idle'
      : activeStage;
    refs.pipelineSubtext.textContent = `${stageDisplay} · ${state.stageLabel || state.runStatus}`;
  }

  // Budget & Circuit-Breaker Gauges via CSSOM setProperty('--pct', ...)
  const b = state.budget || {};
  const stepsUsed = Number(b.steps_used || 0);
  const stepsMax = Math.max(1, Number(b.steps_max || 200));
  const tokensUsed = Number(b.tokens_used || 0);
  const tokensMax = Math.max(1, Number(b.tokens_max || 150000));
  const costUsd = Number(b.cost_usd || 0);
  const costMax = Math.max(0.01, Number(b.cost_max || 0.25));
  const itemsDone = Number(b.items_done || 0);
  const itemsTotal = Number(b.items_total || 0);
  const itemsQuar = Number(b.items_quarantined || 0);

  if (refs.gaugeStepsVal) refs.gaugeStepsVal.textContent = `${stepsUsed} / ${stepsMax}`;
  setCssVar(refs.gaugeStepsFill, '--pct', `${Math.min(100, (stepsUsed / stepsMax) * 100).toFixed(1)}%`);

  if (refs.gaugeTokensVal) refs.gaugeTokensVal.textContent = `${tokensUsed.toLocaleString()} / ${tokensMax.toLocaleString()}`;
  setCssVar(refs.gaugeTokensFill, '--pct', `${Math.min(100, (tokensUsed / tokensMax) * 100).toFixed(1)}%`);

  if (refs.gaugeCostVal) refs.gaugeCostVal.textContent = `$${costUsd.toFixed(4)} / $${costMax.toFixed(2)}`;
  setCssVar(refs.gaugeCostFill, '--pct', `${Math.min(100, (costUsd / costMax) * 100).toFixed(1)}%`);

  if (refs.gaugeItemsVal) {
    refs.gaugeItemsVal.textContent = `${itemsDone} / ${itemsTotal} (${itemsQuar} blocked)`;
  }
  const itemPct = itemsTotal > 0 ? Math.min(100, (itemsDone / itemsTotal) * 100) : 0;
  setCssVar(refs.gaugeItemsFill, '--pct', `${itemPct.toFixed(1)}%`);

  // Top 2.5px progress rail + aria-valuenow sync (MAJOR-6 #4)
  const topRail = document.getElementById('topProgressRail');
  const progressRatio = state.runStatus === 'COMPLETED' ? 1 : itemsTotal > 0 ? Math.min(1, itemsDone / itemsTotal) : 0;
  setCssVar(topRail, '--progress', progressRatio.toFixed(3));
  if (topRail) {
    topRail.setAttribute('aria-valuenow', String(Math.round(progressRatio * 100)));
  }
}

function matchesStreamFilter(entry, filter) {
  const q = refs.searchQuery;
  if (q) {
    const hay = `${entry.event_type || ''} ${entry.tool_name || ''} ${entry.summary || ''} ${entry.stage || ''}`.toLowerCase();
    if (!hay.includes(q)) return false;
  }
  if (filter === 'all') return true;
  const ev = String(entry.event_type || '').toUpperCase();
  const st = String(entry.stage || '').toUpperCase();

  if (filter === 'highlights') {
    return (
      ev.includes('QUARANTINE') ||
      ev.includes('ZOMBIE') ||
      ev.includes('CONTRADICTION') ||
      ev.includes('DEADLINE_CONFLICT') ||
      ev.includes('DEADLINE_ANOMALY') ||
      ev.includes('APPROVAL') ||
      ev.includes('KILL') ||
      ev.includes('RUN_COMPLETED') ||
      ev.includes('POLICY_DENIED')
    );
  }
  if (filter === 'tools') {
    return Boolean(entry.tool_name) || ev.includes('TOOL') || st === 'REACT';
  }
  if (filter === 'security') {
    return (
      st === 'SANITIZE' ||
      st === 'QUARANTINE' ||
      st === 'KILLED' ||
      ev.includes('QUARANTINE') ||
      ev.includes('KILL') ||
      ev.includes('POLICY') ||
      ev.includes('APPROVAL')
    );
  }
  if (filter === 'integrity') {
    return (
      st === 'RETRACTION' ||
      st === 'VERIFY' ||
      ev.includes('ZOMBIE') ||
      ev.includes('RETRACTION') ||
      ev.includes('QUOTE') ||
      ev.includes('DEADLINE') ||
      ev.includes('CLAIM') ||
      ev.includes('CONTRADICTION')
    );
  }
  if (filter === 'vault') {
    return (
      st === 'COMMIT' ||
      st === 'DIGEST' ||
      ev === 'ARTIFACT_PROCESSED' ||
      ev.includes('COMMIT') ||
      ev.includes('PAPER') ||
      ev.includes('DIGEST')
    );
  }
  return true;
}

function classifyAuditSignal(entry) {
  const ev = String(entry.event_type || '').toUpperCase();
  const st = String(entry.stage || '').toUpperCase();

  if (st === 'QUARANTINE' || ev.includes('QUARANTINE')) {
    return { signal: 'quarantine', sticker: 'sticker-quarantine', iconName: 'lock', badge: 'QUARANTINED' };
  }
  if (st === 'KILLED' || ev.includes('KILL') || ev.includes('ZOMBIE') || ev.includes('POLICY_DENIED')) {
    return { signal: 'danger', sticker: 'sticker-danger', iconName: 'shield-alert', badge: ev.includes('ZOMBIE') ? 'ZOMBIE ALERT' : 'CRITICAL' };
  }
  if (ev === 'DEADLINE_CONFLICT_FLAGGED' || ev === 'DEADLINE_ANOMALY_FLAGGED' || ev.includes('CONFLICT')) {
    return { signal: 'warn', sticker: 'sticker-warn', iconName: 'calendar', badge: ev === 'DEADLINE_ANOMALY_FLAGGED' ? 'DATE ANOMALY' : 'DATE CONFLICT' };
  }
  if (ev.includes('APPROVAL') || ev.includes('CONTRADICTION')) {
    return { signal: 'warn', sticker: 'sticker-warn', iconName: 'alert-triangle', badge: ev.includes('APPROVAL') ? 'TIER-2 GATE' : 'CONTRADICTION' };
  }
  if (ev === 'ARTIFACT_PROCESSED') {
    return { signal: 'processed', sticker: 'sticker-safe', iconName: 'file-text', badge: 'PROCESSED' };
  }
  if (ev === 'RUN_COMPLETED' || ev.includes('COMMITTED') || ev.includes('VERIFIED')) {
    return { signal: 'safe', sticker: 'sticker-safe', iconName: 'shield-check', badge: st || 'VERIFIED' };
  }
  return { signal: 'cobalt', sticker: 'sticker-cobalt', iconName: 'activity', badge: st || 'EVENT' };
}

function createStreamRowNode(entry) {
  const tierLabel =
    entry.tier !== null && entry.tier !== undefined ? `Tier ${entry.tier}` : 'System';
  const stageLabel = entry.stage || 'SYS';
  const metaBadgeText = `${tierLabel} · ${stageLabel}`;
  const clsInfo = classifyAuditSignal(entry);
  const humanTitle = HUMAN_EVENT_LABELS[entry.event_type] || String(entry.event_type || 'Event').replace(/_/g, ' ').toLowerCase();

  return el(
    'div',
    {
      className: 'timeline-card',
      role: 'button',
      tabindex: '0',
      'aria-label': `Inspect event ${entry.seq}: ${humanTitle}`,
      dataset: { seq: String(entry.seq), signal: clsInfo.signal },
      events: {
        click: () => openEventForensicsDrawer(entry),
        keydown: (e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            openEventForensicsDrawer(entry);
          }
        },
      },
    },
    [
      el('div', { className: 'timeline-card-main' }, [
        el('span', {
          className: 'stream-seq-badge',
          text: `#${String(entry.seq).padStart(2, '0')}`,
        }),
        el('div', { className: 'timeline-card-body' }, [
          el('div', { className: 'timeline-card-head' }, [
            icon(clsInfo.iconName, 14),
            el('span', {
              className: 'stream-row-title',
              text: humanTitle,
            }),
            entry.tool_name
              ? el('span', {
                  className: 'timeline-tool-chip',
                  text: entry.tool_name,
                })
              : null,
          ]),
          el('div', {
            className: 'timeline-card-summary',
            text: entry.summary || '',
          }),
        ]),
      ]),
      el('div', { className: 'timeline-card-meta' }, [
        el('span', { className: `sticker-tag ${clsInfo.sticker}`, text: metaBadgeText }),
        el('span', { className: 'stream-row-arrow' }, [icon('arrow-right', 14)]),
      ]),
    ]
  );
}

/**
 * Append a single audit event incrementally in O(1) while strictly enforcing the 200-node DOM cap.
 * @param {Record<string, any>} entry
 */
export function appendStreamEventDOM(entry) {
  if (!refs.mounted || !refs.streamList) return;
  if (refs.renderedSeqs.has(entry.seq)) return;

  // Clear initial IDLE placeholder row on first real event
  if (refs.renderedSeqs.size === 0) {
    clearNode(refs.streamList);
  }
  refs.renderedSeqs.add(entry.seq);

  const filter = store.getState().streamFilter;
  if (matchesStreamFilter(entry, filter)) {
    const row = createStreamRowNode(entry);
    refs.streamList.insertBefore(row, refs.streamList.firstChild);

    // Enforce strict <= 200 DOM node cap
    while (refs.streamList.childElementCount > MAX_STREAM_DOM_NODES) {
      refs.streamList.removeChild(refs.streamList.lastChild);
    }
  }

  if (refs.streamCountBadge) {
    refs.streamCountBadge.textContent = `${refs.streamList.childElementCount} / 200 DOM CAP`;
  }
}

/**
 * Rebuild visible stream rows when the user changes category filter or resets stream.
 */
export function rebuildStreamDOM() {
  if (!refs.mounted || !refs.streamList) return;
  const { auditEvents, streamFilter } = store.getState();
  if (!auditEvents.length) {
    renderEmptyStreamPlaceholder();
    if (refs.streamCountBadge) refs.streamCountBadge.textContent = '0 / 200 DOM CAP';
    return;
  }

  clearNode(refs.streamList);
  refs.renderedSeqs.clear();

  const matching = auditEvents.filter((e) => matchesStreamFilter(e, streamFilter));
  const tail = matching.slice(-MAX_STREAM_DOM_NODES).reverse();
  for (const entry of tail) {
    refs.renderedSeqs.add(entry.seq);
    refs.streamList.appendChild(createStreamRowNode(entry));
  }
  if (refs.streamCountBadge) {
    refs.streamCountBadge.textContent = `${refs.streamList.childElementCount} / 200 DOM CAP`;
  }
}

function setStreamFilter(filterId) {
  store.setState({ streamFilter: filterId }, 'stream_filter');
  for (const [id, btn] of refs.filterBtns.entries()) {
    btn.classList.toggle('is-active', id === filterId);
  }
  rebuildStreamDOM();
}

let lastDrawerOpener = null;

/**
 * Slide-over Event Forensics Drawer (`prev_hash -> entry_hash`, tier badge, redacted details).
 * @param {Record<string, any>} entry
 */
export function openEventForensicsDrawer(entry) {
  const drawer = document.getElementById('forensicsDrawer');
  const backdrop = document.getElementById('drawerBackdrop');
  if (!drawer || !backdrop) return;
  lastDrawerOpener = document.activeElement instanceof HTMLElement ? document.activeElement : null;

  clearNode(drawer);
  const tierText = entry.tier !== null && entry.tier !== undefined ? `Tier ${entry.tier}` : 'Kernel';
  const closeBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn-secondary',
      events: { click: () => closeDrawers() },
    },
    [icon('x', 14), el('span', { text: 'Close' })]
  );

  drawer.appendChild(
    el('div', { className: 'stream-toolbar' }, [
      el('div', null, [
        el('div', { className: 'section-eyebrow', text: `AUDIT SEQ #${entry.seq} // EVENT FORENSICS` }),
        el('h3', { className: 'editorial-h2', text: entry.event_type }),
      ]),
      closeBtn,
    ])
  );

  drawer.appendChild(
    el('div', { className: 'subbar-left' }, [
      el('span', { className: 'sticker-tag sticker-cobalt', text: `STAGE: ${entry.stage}` }),
      el('span', { className: 'sticker-tag sticker-safe', text: `POLICY: ${tierText}` }),
      el('span', { className: 'sticker-tag sticker-warn', text: `LATENCY: ${entry.latency_ms || 0}ms` }),
    ])
  );

  drawer.appendChild(
    el('div', { className: 'gauge-card' }, [
      el('div', { className: 'gauge-label', text: 'DECISION SUMMARY' }),
      el('div', { text: entry.summary || '' }),
      entry.artifact_id
        ? el('div', { className: 'mono', text: `Artifact ID: ${entry.artifact_id}` })
        : null,
      entry.tool_name ? el('div', { className: 'mono', text: `Tool: ${entry.tool_name}` }) : null,
    ])
  );

  drawer.appendChild(
    el('div', { className: 'gauge-card dot-grid-obsidian' }, [
      el('div', { className: 'gauge-label', text: 'SHA-256 CRYPTOGRAPHIC LINKAGE' }),
      el('div', { className: 'mono', text: `PREV_HASH : ${entry.prev_hash || 'GENESIS'}` }),
      el('div', { className: 'mono', text: `ENTRY_HASH: ${entry.entry_hash || ''}` }),
      el('div', { className: 'mono', text: `TIMESTAMP : ${entry.ts || ''}` }),
    ])
  );

  drawer.appendChild(
    el('div', { className: 'gauge-card' }, [
      el('div', { className: 'gauge-label', text: 'REDACTED PAYLOAD & RATIONALE (SecretScrubber Verified)' }),
      el('pre', {
        className: 'bibtex-pre',
        text: JSON.stringify(entry.details || {}, null, 2),
      }),
    ])
  );

  backdrop.hidden = false;
  drawer.hidden = false;
  drawer.removeAttribute('inert');
  drawer.inert = false;
  closeBtn.focus();
}

/**
 * Slide-over Policy & Watchlist Inspector Drawer (`GET /api/v1/policy`).
 */
export async function openPolicyDrawer() {
  const drawer = document.getElementById('policyDrawer');
  const backdrop = document.getElementById('drawerBackdrop');
  if (!drawer || !backdrop) return;
  lastDrawerOpener = document.activeElement instanceof HTMLElement ? document.activeElement : null;

  let policy = store.getState().policyData;
  let loadError = null;
  if (!policy) {
    try {
      const fetched = await api.getPolicy();
      // Abort guard on rapid double-click (MINOR-3)
      if (fetched === null) return;
      policy = fetched;
      store.setState({ policyData: policy }, 'policy');
    } catch (err) {
      loadError = err.message;
    }
  }

  clearNode(drawer);
  const closeBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn-secondary',
      events: { click: () => closeDrawers() },
    },
    [icon('x', 14), el('span', { text: 'Close' })]
  );

  drawer.appendChild(
    el('div', { className: 'stream-toolbar' }, [
      el('div', null, [
        el('div', { className: 'section-eyebrow', text: 'IMMUTABLE WATCHLIST & 3-TIER POLICY KERNEL' }),
        el('h3', { className: 'editorial-h2', text: 'Policy & Watchlist Inspector' }),
      ]),
      closeBtn,
    ])
  );

  if (loadError) {
    drawer.appendChild(el('div', { text: `Failed to load policy: ${loadError}` }));
  }

  if (policy) {
    drawer.appendChild(
      el('div', { className: 'sticker-tag sticker-danger' }, [
        icon('lock', 12),
        el('span', { text: 'LOCKED DURING PATROL — TIER-2 PROTECTED (IMMUTABLE AT SEQ=0)' }),
      ])
    );

    drawer.appendChild(
      el('div', { className: 'gauge-card dot-grid-obsidian' }, [
        el('div', { className: 'gauge-label', text: 'WATCHLIST GENESIS HASH' }),
        el('div', { className: 'mono', text: `Name: ${policy.watchlist_name}` }),
        el('div', { className: 'mono', text: `SHA-256: ${policy.watchlist_sha256}` }),
      ])
    );

    drawer.appendChild(
      el('div', { className: 'gauge-card' }, [
        el('div', { className: 'gauge-label', text: 'RESEARCH TOPICS' }),
        el('div', { className: 'filter-pills' }, (policy.topics || []).map((t) => el('span', { className: 'sticker-tag sticker-cobalt', text: t }))),
      ])
    );

    drawer.appendChild(
      el('div', { className: 'gauge-card' }, [
        el('div', { className: 'gauge-label', text: 'SSRF-GUARDED ALLOWED DOMAINS' }),
        el('div', { className: 'filter-pills' }, (policy.allowed_domains || []).map((d) => el('span', { className: 'sticker-tag sticker-safe', text: d }))),
      ])
    );

    drawer.appendChild(
      el('div', { className: 'gauge-card' }, [
        el('div', { className: 'gauge-label', text: '3-TIER CAPABILITY MATRIX & HARD BUDGETS' }),
        el('pre', {
          className: 'bibtex-pre',
          text: JSON.stringify({ budgets: policy.budgets, capability_tiers: policy.capability_tiers }, null, 2),
        }),
      ])
    );
  }

  backdrop.hidden = false;
  drawer.hidden = false;
  drawer.removeAttribute('inert');
  drawer.inert = false;
  closeBtn.focus();
}

export function closeDrawers() {
  const backdrop = document.getElementById('drawerBackdrop');
  for (const id of ['forensicsDrawer', 'policyDrawer']) {
    const d = document.getElementById(id);
    if (d) {
      d.hidden = true;
      d.setAttribute('inert', '');
      d.inert = true;
    }
  }
  if (backdrop) backdrop.hidden = true;
  if (lastDrawerOpener && typeof lastDrawerOpener.focus === 'function') {
    lastDrawerOpener.focus();
    lastDrawerOpener = null;
  }
}
