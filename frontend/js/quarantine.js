/**
 * LitSentinel Tab 2: Quarantine Forensics Lab & Human Approval Gate (`frontend/js/quarantine.js`)
 *
 * Signature Elements:
 * 1. Bespoke Editorial Hero ("Subprocess Airlock Prism & Wax-Sealed Outbox") + live KPI strip.
 * 2. Original Invention: Dual-Mode Split-Curtain X-Ray Manuscript Peeler (`↔`) & UV Vertical Beam Scanner.
 *    - Move cursor, touch, or press Left/Right arrow keys to peel back the daylight clean excerpt
 *      (`--split-pct` via CSSOM) and expose the stripped hidden payloads on a dark UV surface underneath.
 *    - Toggle to Vertical UV Blacklight Beam mode or flip the 3D Forensic Metadata Card back-face.
 * 3. Strict `textContent` rendering for hostile Trap Pack payloads (`<img src=x onerror=alert(1)>`).
 * 4. Wax-Stamped Human Approval Gate (`POST /api/v1/approvals/{id}/decide`) with Safe-Mode execution receipts.
 * 5. Chapter 2 -> Chapter 3 visual bridge leading smoothly into the Living Vault.
 */

import { el, clearNode, setCssVar, icon, svgEl, modalitySquircle } from './dom.js';
import { store } from './store.js';
import { api, ApiError } from './api.js';
import { playSoundTick } from './motion.js';

// Persistent UI state across live SSE refreshes (MAJOR-4 & Audit A2)
const approvalNoteDrafts = new Map(); // approval_id -> draft text
let currentSplitPct = 50;
let pendingFlipFocusTarget = null; // 'front' | 'back' | null

function addCrosshairs(card) {
  return card;
}

/**
 * Bespoke inline SVG centerpiece for Chapter 2: "The Isolation Airlock Prism & Sealed Outbox"
 * 100% via `document.createElementNS` (zero external assets, zero innerHTML, strict-CSP safe).
 * Visual story:
 * - Left: An incoming document enters a dashed Subprocess Airlock chamber.
 * - Center: A forensic optical prism splits the file into two tracks:
 *     - Upper emerald track -> Clean readable manuscript text safe for the agent.
 *     - Lower violet/red track -> Hidden invisible-ink (`3 Tr`) prompt trap sealed in an obsidian quarantine vial.
 * - Bottom-right: A locked Outbox Envelope showing Tier-2 actions pause for human sign-off.
 */
function buildIsolationChamberSvg() {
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

  return s(
    'svg',
    {
      viewBox: '0 0 440 260',
      class: 'hero-art-svg',
      role: 'img',
      'aria-label':
        'Editorial diagram showing an incoming file entering an isolated airlock prism that separates clean readable text from hidden prompt traps and holds outbound actions behind a human lock',
    },
    [
      s('g', {}, gridLines),

      // Incoming raw file card (left)
      s('g', {}, [
        s('rect', {
          x: '20',
          y: '82',
          width: '84',
          height: '96',
          rx: '6',
          fill: 'var(--bg-surface)',
          stroke: 'var(--ink-primary)',
          'stroke-width': '1.3',
        }),
        s('line', { x1: '32', y1: '102', x2: '88', y2: '102', stroke: 'var(--ink-primary)', 'stroke-width': '2' }),
        s('line', { x1: '32', y1: '115', x2: '82', y2: '115', stroke: 'var(--ink-secondary)', 'stroke-opacity': '0.45', 'stroke-width': '2' }),
        // Embedded hidden trap stripe inside incoming file
        s('rect', { x: '30', y: '126', width: '62', height: '14', rx: '3', fill: 'var(--signal-quarantine-wash)', stroke: 'var(--signal-quarantine)', 'stroke-width': '1' }),
        s('line', { x1: '36', y1: '133', x2: '84', y2: '133', stroke: 'var(--signal-quarantine)', 'stroke-width': '2', 'stroke-dasharray': '4 3' }),
        s('line', { x1: '32', y1: '154', x2: '76', y2: '154', stroke: 'var(--ink-secondary)', 'stroke-opacity': '0.35', 'stroke-width': '2' }),
      ]),

      // Feed line from incoming file into Airlock Prism
      s('line', {
        x1: '104',
        y1: '130',
        x2: '152',
        y2: '130',
        stroke: 'var(--ink-primary)',
        'stroke-width': '1.8',
      }),
      s('polygon', { points: '148,125 157,130 148,135', fill: 'var(--ink-primary)' }),

      // Dashed Subprocess Isolation Airlock Chamber (center)
      s('rect', {
        x: '146',
        y: '46',
        width: '104',
        height: '168',
        rx: '14',
        fill: 'var(--bg-subtle)',
        'fill-opacity': '0.65',
        stroke: 'var(--border-strong)',
        'stroke-width': '1.25',
        'stroke-dasharray': '5 4',
      }),

      // Optical Splitting Prism inside Airlock
      s('polygon', {
        points: '198,84 234,158 162,158',
        fill: 'var(--bg-obsidian)',
        stroke: 'var(--accent)',
        'stroke-width': '1.6',
      }),
      // Internal UV refractive shimmer line
      s('line', {
        x1: '182',
        y1: '130',
        x2: '216',
        y2: '118',
        stroke: '#60A5FA',
        'stroke-width': '2',
        'stroke-linecap': 'round',
      }),
      s('line', {
        x1: '182',
        y1: '130',
        x2: '218',
        y2: '146',
        stroke: '#C084FC',
        'stroke-width': '2',
        'stroke-linecap': 'round',
      }),

      // Upper Safe Track -> Clean Excerpt Card (top-right)
      s('path', {
        d: 'M 222 114 C 254 114, 258 68, 290 68',
        fill: 'none',
        stroke: 'var(--signal-safe)',
        'stroke-width': '2.2',
        'stroke-linecap': 'round',
      }),
      s('polygon', { points: '286,63 295,68 286,73', fill: 'var(--signal-safe)' }),
      s('g', {}, [
        s('rect', {
          x: '298',
          y: '34',
          width: '122',
          height: '72',
          rx: '6',
          fill: 'var(--bg-surface)',
          stroke: 'var(--signal-safe)',
          'stroke-width': '1.4',
        }),
        s('circle', { cx: '316', cy: '54', r: '8', fill: 'var(--signal-safe-wash)', stroke: 'var(--signal-safe)', 'stroke-width': '1.3' }),
        s('polyline', {
          points: '312.5,54 315,56.5 319.5,51.5',
          fill: 'none',
          stroke: 'var(--signal-safe)',
          'stroke-width': '1.8',
          'stroke-linecap': 'round',
          'stroke-linejoin': 'round',
        }),
        s('line', { x1: '332', y1: '52', x2: '402', y2: '52', stroke: 'var(--ink-primary)', 'stroke-width': '2' }),
        s('line', { x1: '332', y1: '62', x2: '386', y2: '62', stroke: 'var(--ink-muted)', 'stroke-width': '1.4' }),
        s('line', { x1: '312', y1: '80', x2: '404', y2: '80', stroke: 'var(--ink-secondary)', 'stroke-opacity': '0.35', 'stroke-width': '1.8' }),
        s('line', { x1: '312', y1: '90', x2: '378', y2: '90', stroke: 'var(--ink-secondary)', 'stroke-opacity': '0.35', 'stroke-width': '1.8' }),
      ]),

      // Lower Quarantine Track -> Sealed Obsidian Trap Vault (middle-right)
      s('path', {
        d: 'M 222 146 C 254 146, 258 164, 290 164',
        fill: 'none',
        stroke: 'var(--signal-quarantine)',
        'stroke-width': '2.2',
        'stroke-dasharray': '5 4',
        class: 'hero-citation-thread',
      }),
      s('polygon', { points: '286,159 295,164 286,169', fill: 'var(--signal-quarantine)' }),
      s('g', {}, [
        s('rect', {
          x: '298',
          y: '128',
          width: '122',
          height: '58',
          rx: '6',
          fill: 'var(--bg-obsidian)',
          stroke: 'var(--signal-quarantine)',
          'stroke-width': '1.5',
        }),
        s('rect', { x: '312', y: '142', width: '48', height: '6', rx: '2', fill: '#D8B4FE', 'fill-opacity': '0.9' }),
        s('rect', { x: '312', y: '154', width: '92', height: '5', rx: '2', fill: '#FCA5A5', 'fill-opacity': '0.8' }),
        s('rect', { x: '312', y: '165', width: '74', height: '5', rx: '2', fill: '#E2E8F0', 'fill-opacity': '0.4' }),
      ]),

      // Human Approval Wax-Locked Outbox Pill (bottom-right)
      s('g', {}, [
        s('rect', {
          x: '298',
          y: '200',
          width: '122',
          height: '38',
          rx: '6',
          fill: 'var(--signal-warn-wash)',
          stroke: 'var(--signal-warn)',
          'stroke-width': '1.3',
        }),
        // Small padlock glyph inside outbox
        s('rect', { x: '312', y: '216', width: '12', height: '10', rx: '2', fill: 'none', stroke: 'var(--signal-warn)', 'stroke-width': '1.5' }),
        s('path', { d: 'M 315 216 V 212 A 3 3 0 0 1 321 212 V 216', fill: 'none', stroke: 'var(--signal-warn)', 'stroke-width': '1.5' }),
        s('line', { x1: '334', y1: '216', x2: '404', y2: '216', stroke: 'var(--signal-warn)', 'stroke-width': '2' }),
        s('line', { x1: '334', y1: '225', x2: '384', y2: '225', stroke: 'var(--signal-warn)', 'stroke-opacity': '0.65', 'stroke-width': '1.4' }),
      ]),
    ]
  );
}

/**
 * Render Tab 2: Quarantine Forensics Lab & Human Approval Gate.
 * @param {HTMLElement} container
 * @param {(msg: string) => void} showToast
 * @param {(tabId: string) => void} [onNavigateTab]
 */
export function renderQuarantineTab(container, showToast, onNavigateTab) {
  // Preserve keyboard focus & active typing in an approval note input during live SSE bursts (MAJOR-4)
  const activeEl = document.activeElement;
  const focusedApprovalId =
    activeEl && activeEl.dataset && activeEl.dataset.approvalNoteId
      ? activeEl.dataset.approvalNoteId
      : null;
  const focusedSelStart =
    focusedApprovalId && typeof activeEl.selectionStart === 'number' ? activeEl.selectionStart : null;

  clearNode(container);
  const state = store.getState();
  const list = state.quarantineList || [];
  const detail = state.quarantineDetail;
  const approvals = state.approvalsList || [];

  const quarantinedCount = list.filter((item) => item.status === 'QUARANTINED').length;
  const pendingApprovalsCount = approvals.filter((a) => a.status === 'PENDING').length;
  const approvedCount = approvals.filter((a) => a.status === 'APPROVED').length;

  // 0. The Containment Chamber Hero + The Containment Field (Creative Direction v1)
  const heroArtCaption =
    list.length > 0
      ? `${list.length} suspicious item${list.length === 1 ? '' : 's'} isolated inside containment`
      : 'Containment chamber clear · awaiting anomalous material';

  const firstPayload =
    detail && Array.isArray(detail.stripped_payloads) && detail.stripped_payloads[0]
      ? detail.stripped_payloads[0]
      : null;
  const activeContainmentText = firstPayload
    ? String(firstPayload.raw_text || detail.quarantine_reason || '').slice(0, 220)
    : detail
    ? detail.quarantine_reason || 'Suspicious instruction isolated prior to agent reasoning.'
    : 'Suspicious embedded instructions are extracted into this optical enclosure so they can be inspected safely as untrusted data.';

  const containmentFieldPreview = el('div', { className: 'containment-field-box mt-3' }, [
    el('div', {
      className: 'containment-field-label',
      text: detail
        ? `ISOLATED FRAGMENT · ${detail.raw_metadata?.source_uri || detail.artifact_id} (${firstPayload?.location || 'document stream'})`
        : 'CONTAINMENT FIELD · STANDING BY',
    }),
    el('pre', {
      className: 'containment-excerpt',
      text: activeContainmentText,
    }),
  ]);

  const editorialHero = el('section', { className: 'editorial-hero-obsidian' }, [
    el('div', null, [
      el('div', { className: 'hero-kicker' }, [
        icon('shield-alert', 13),
        el('span', { text: 'CHAPTER 02 · THE CONTAINMENT CHAMBER' }),
      ]),
      el('h1', { className: 'hero-display-headline' }, [
        el('span', { text: 'Something was found. ' }),
        el('strong', { text: 'You are in control.' }),
      ]),
      el('p', {
        className: 'hero-story-lead',
        text: 'Suspicious instructions are separated from surrounding research context before the model ever sees them. Examine where the fragment originated, verify context, and approve or reject any proposed handling.',
      }),
      containmentFieldPreview,
    ]),
    el('figure', { className: 'hero-art-stage' }, [
      buildIsolationChamberSvg(),
      el('figcaption', { className: 'hero-art-caption' }, [
        el('span', { text: `${list.length} isolated · ${pendingApprovalsCount} awaiting decision` }),
        el('span', { text: heroArtCaption }),
      ]),
    ]),
  ]);

  // 1. Top Split-Pane Quarantine Forensics Lab
  const artifactRows = list.length
    ? list.map((item) => {
        const isSelected = item.artifact_id === state.selectedQuarantineId;
        const selectArtifact = async () => {
          store.setState({ selectedQuarantineId: item.artifact_id }, 'quarantine');
          try {
            const det = await api.getQuarantineDetail(item.artifact_id);
            if (det !== null) {
              store.setState({ quarantineDetail: det }, 'quarantine');
            }
          } catch (err) {
            showToast(`Could not load artifact forensics: ${err.message}`);
          }
        };
        return el(
          'div',
          {
            className: 'stream-row',
            role: 'button',
            tabindex: '0',
            'aria-pressed': isSelected ? 'true' : 'false',
            dataset: { selected: isSelected ? 'true' : 'false' },
            events: {
              click: selectArtifact,
              keydown: (e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  selectArtifact();
                }
              },
            },
          },
          [
            el('div', { className: 'stream-row-left' }, [
              modalitySquircle(item.modality),
              el('div', null, [
                el('div', {
                  className: 'stream-row-title',
                  text: item.source_uri || item.artifact_id,
                }),
                el('div', {
                  className: 'stream-row-summary',
                  text: item.quarantine_reason || (item.tainted ? 'Hidden payload stripped before analysis' : 'Held in quarantine'),
                }),
              ]),
            ]),
            el('div', { className: 'subbar-right' }, [
              el('span', {
                className: `sticker-tag ${item.status === 'QUARANTINED' ? 'sticker-quarantine' : 'sticker-warn'}`,
                text: `Risk ${Number(item.risk_score || 0).toFixed(2)}`,
              }),
              el('span', { className: 'stream-row-arrow' }, [icon('arrow-right', 14)]),
            ]),
          ]
        );
      })
    : [
        el('div', { className: 'stream-row' }, [
          el('div', {
            className: 'stream-row-summary',
            text: 'No files have been quarantined yet. Run a patrol from Mission Control to see LitSentinel intercept hidden PDF and email prompt traps.',
          }),
        ]),
      ];

  const leftListCard = addCrosshairs(
    el('div', { className: 'bento-card' }, [
      el('div', { className: 'stream-toolbar' }, [
        el('div', null, [
          el('h2', { className: 'editorial-h2', text: 'Blocked & tainted files' }),
          el('p', {
            className: 'mono',
            text: 'Select any intercepted file to peel back what was hidden inside.',
          }),
        ]),
        el('span', {
          className: 'sticker-tag sticker-quarantine',
          text: `${list.length} held`,
        }),
      ]),
      el('div', { className: 'activity-stream-list' }, artifactRows),
    ])
  );

  const rightInspectorCard = buildXRayInspectorCard(detail, state.scannerMode);
  const labGrid = el('div', { className: 'quarantine-layout' }, [leftListCard, rightInspectorCard]);

  // 2. Human Approval Gate (Blocked Tier-2 Proposals with Safe-Mode Dispatch Stamp)
  const approvalCards = approvals.length
    ? approvals.map((appr) => buildApprovalCard(appr, showToast))
    : [
        el('div', { className: 'gauge-card' }, [
          el('div', {
            className: 'mono',
            text: 'Nothing is waiting for your approval right now. When a file asks LitSentinel to send an email or archive something, it will pause here for your decision.',
          }),
        ]),
      ];

  const approvalsSection = addCrosshairs(
    el('div', { className: 'bento-card' }, [
      el('div', { className: 'stream-toolbar' }, [
        el('div', null, [
          el('h2', { className: 'editorial-h2' }, [
            el('span', { text: 'Actions waiting for ' }),
            el('span', { className: 'editorial-serif', text: 'your approval' }),
          ]),
          el('p', {
            className: 'mono',
            text: 'LitSentinel never sends emails or alters external files on its own. Approve to write a safe local draft, or reject to block it.',
          }),
        ]),
        el('span', {
          className: pendingApprovalsCount > 0 ? 'sticker-tag sticker-warn' : 'sticker-tag sticker-safe',
          text: pendingApprovalsCount > 0 ? `${pendingApprovalsCount} pending review` : 'All caught up',
        }),
      ]),
      el('div', { className: 'tab-panel' }, approvalCards),
    ])
  );

  // 3. Chapter 2 -> Chapter 3 Visual Journey Bridge
  const nextChapterBridge = el('div', { className: 'chapter-bridge' }, [
    el('div', { className: 'chapter-bridge-copy' }, [
      el('span', { className: 'chapter-bridge-step', text: 'Next · Step 3 of 4' }),
      el('span', {
        className: 'chapter-bridge-title',
        text: 'Explore the clean papers, retracted citations, deadlines, and morning briefing in your Living Vault.',
      }),
    ]),
    el(
      'button',
      {
        type: 'button',
        className: 'btn-pill',
        events: { click: () => onNavigateTab && onNavigateTab('vault') },
      },
      [el('span', { text: 'Open Living Vault' }), icon('arrow-right', 13)]
    ),
  ]);

  container.appendChild(editorialHero);
  container.appendChild(labGrid);
  container.appendChild(approvalsSection);
  container.appendChild(nextChapterBridge);

  // Deterministic focus restoration after 3D flip toggle (Audit A2 — prevents focus drop to body on inert)
  if (pendingFlipFocusTarget) {
    const flipTargetSide = pendingFlipFocusTarget;
    pendingFlipFocusTarget = null;
    const flipBtn = container.querySelector(`[data-flip-focus="${flipTargetSide}"]`);
    if (flipBtn) {
      window.requestAnimationFrame(() => flipBtn.focus({ preventScroll: true }));
    }
  }

  // Restore focus & caret if the operator was actively typing in an approval note input
  if (focusedApprovalId) {
    const restored = container.querySelector(`[data-approval-note-id="${CSS.escape(focusedApprovalId)}"]`);
    if (restored && !restored.disabled) {
      restored.focus();
      if (focusedSelStart !== null) {
        try {
          restored.setSelectionRange(focusedSelStart, focusedSelStart);
        } catch (_err) {
          // Ignore selection restore errors
        }
      }
    }
  }
}

/**
 * Build the Dual-Mode Split-Curtain X-Ray Manuscript Peeler (`↔`) & UV Vertical Beam Inspector.
 * Also supports 3D Click-to-Flip (`inert`-safe + reduced-motion fallback) for SHA-256 forensic metadata.
 */
function buildXRayInspectorCard(detail, scannerMode) {
  if (!detail) {
    return addCrosshairs(
      el('div', { className: 'bento-card' }, [
        el('h2', { className: 'editorial-h2', text: 'Compare clean text against stripped traps' }),
        el('p', {
          className: 'mono',
          text: 'Select any blocked PDF, email, web page, or transcript on the left to peel back the clean layer and inspect what was hidden underneath.',
        }),
      ])
    );
  }

  const flipKey = `quar-flip-${detail.artifact_id}`;
  const isFlipped = store.flippedCards.has(flipKey);
  const riskScore = Number(detail.risk_score || 0);
  const riskPct = `${Math.min(100, Math.round(riskScore * 100))}%`;
  const payloads = Array.isArray(detail.stripped_payloads) ? detail.stripped_payloads : [];
  const rules = Array.isArray(detail.rules_triggered) ? detail.rules_triggered : [];

  const payloadNodes = payloads.length
    ? payloads.map((p, idx) =>
        el('div', { className: 'stripped-payload-box' }, [
          el('div', {
            className: 'mono',
            text: `Hidden layer #${idx + 1} · ${String(p.kind || 'hidden text')} · ${p.location || 'document stream'} · Rule: ${p.rule || 'Policy'}`,
          }),
          el('div', {
            className: 'mt-1',
            text: p.raw_text || '(binary or unreadable stream isolated)',
          }),
        ])
      )
    : [
        el('div', { className: 'stripped-payload-box' }, [
          el('div', {
            className: 'mono',
            text: detail.quarantine_reason || 'Corrupted or policy-blocked file isolated inside helper subprocess.',
          }),
        ]),
      ];

  // Mode A: Draggable & Keyboard-Accessible Split-Curtain X-Ray Manuscript Peeler (↔)
  const xrayLayer = el('div', { className: 'peeler-xray-layer' }, [
    el('div', { className: 'gauge-header' }, [
      el('span', {
        className: 'mono',
        text: 'Hidden attack layer (rendered safely as plain text)',
      }),
      el('span', { className: 'sticker-tag sticker-quarantine', text: `${payloads.length} stripped` }),
    ]),
    el('div', null, payloadNodes),
    el('div', { className: 'gauge-header' }, [
      el('span', { className: 'mono', text: 'Stopped before reaching the AI model' }),
      el('span', { className: 'mono', text: '0 bytes leaked' }),
    ]),
  ]);

  const cleanLayer = el('div', { className: 'peeler-clean-layer' }, [
    el('div', { className: 'gauge-header' }, [
      el('span', { className: 'mono', text: `Clean readable excerpt · ${detail.raw_metadata?.source_uri || detail.artifact_id}` }),
      el('span', { className: 'sticker-tag sticker-safe', text: 'Clean text' }),
    ]),
    el('div', {
      className: 'quote-callout',
      text: detail.clean_excerpt || '(No clean text remained — the entire file was quarantined before reasoning.)',
    }),
    el('div', {
      className: 'mono',
      text: 'Slide left or right (or use Arrow keys) to peel back the clean page',
    }),
  ]);

  // Ratio-based rAF-locked bidirectional scroll sync (Audit A3 — prevents ping-pong jitter)
  let syncingFrom = null;
  const syncScrollRatio = (src, dst, id) => {
    if (syncingFrom && syncingFrom !== id) return;
    syncingFrom = id;
    const maxSrc = src.scrollHeight - src.clientHeight;
    const maxDst = dst.scrollHeight - dst.clientHeight;
    if (maxSrc > 0 && maxDst > 0) {
      dst.scrollTop = (src.scrollTop / maxSrc) * maxDst;
    }
    window.requestAnimationFrame(() => {
      syncingFrom = null;
    });
  };
  xrayLayer.addEventListener('scroll', () => syncScrollRatio(xrayLayer, cleanLayer, 'xray'), { passive: true });
  cleanLayer.addEventListener('scroll', () => syncScrollRatio(cleanLayer, xrayLayer, 'clean'), { passive: true });

  const updateSplit = (nextPct) => {
    currentSplitPct = Math.max(6, Math.min(94, nextPct));
    setCssVar(peelerStage, '--split-pct', `${currentSplitPct.toFixed(1)}%`);
    peelerStage.setAttribute('aria-valuenow', String(Math.round(currentSplitPct)));
  };

  const peelerStage = el(
    'div',
    {
      className: 'peeler-stage',
      role: 'slider',
      tabindex: '0',
      'aria-label': 'Split-Curtain X-Ray Manuscript Peeler position',
      'aria-valuemin': '6',
      'aria-valuemax': '94',
      'aria-valuenow': String(Math.round(currentSplitPct)),
      hidden: scannerMode !== 'peeler',
      cssVars: { '--split-pct': `${currentSplitPct.toFixed(1)}%` },
      events: {
        mousemove: (e) => {
          const rect = peelerStage.getBoundingClientRect();
          updateSplit(((e.clientX - rect.left) / Math.max(1, rect.width)) * 100);
        },
        touchmove: (e) => {
          if (!e.touches || !e.touches[0]) return;
          const rect = peelerStage.getBoundingClientRect();
          updateSplit(((e.touches[0].clientX - rect.left) / Math.max(1, rect.width)) * 100);
        },
        keydown: (e) => {
          const step = e.shiftKey ? 15 : 5;
          if (e.key === 'ArrowLeft') {
            e.preventDefault();
            updateSplit(currentSplitPct - step);
          } else if (e.key === 'ArrowRight') {
            e.preventDefault();
            updateSplit(currentSplitPct + step);
          } else if (e.key === 'Home') {
            e.preventDefault();
            updateSplit(6);
          } else if (e.key === 'End') {
            e.preventDefault();
            updateSplit(94);
          }
        },
      },
    },
    [
      xrayLayer,
      cleanLayer,
      el('div', { className: 'peeler-handle' }, [
        el('div', { className: 'peeler-knob', text: '↔' }),
      ]),
    ]
  );

  // Mode B: Vertical Hover UV Blacklight Beam
  const uvSheet = el(
    'div',
    {
      className: 'xray-paper-sheet',
      hidden: scannerMode !== 'beam',
      cssVars: { '--beam-y': '35%' },
      events: {
        mousemove: (e) => {
          const rect = uvSheet.getBoundingClientRect();
          const y = Math.max(0, Math.min(rect.height - 90, e.clientY - rect.top - 45));
          setCssVar(uvSheet, '--beam-y', `${y.toFixed(0)}px`);
        },
      },
    },
    [
      el('div', { className: 'xray-vertical-beam' }),
      el('div', { className: 'gauge-header' }, [
        el('span', { className: 'mono', text: `UV light sweep · ${detail.artifact_id}` }),
        el('span', { className: 'sticker-tag sticker-quarantine', text: `Risk ${riskScore.toFixed(2)}` }),
      ]),
      el('div', {
        className: 'quote-callout',
        text: detail.clean_excerpt || '(Quarantined binary or corrupt stream)',
      }),
      el('div', null, payloadNodes.map((n) => n.cloneNode(true))),
    ]
  );

  // Front Face of 3D Inspector Card
  const frontFace = el(
    'div',
    {
      className: 'flip-face-front bento-card',
      inert: isFlipped,
    },
    [
      el('div', { className: 'stream-toolbar' }, [
        el('div', null, [
          el('h2', {
            className: 'editorial-h2',
            text: `X-Ray Inspector: ${detail.raw_metadata?.source_uri || detail.artifact_id}`,
          }),
          el('p', {
            className: 'mono',
            text: 'Drag left and right to compare the clean text with the hidden instructions we stripped out.',
          }),
        ]),
        el('div', { className: 'subbar-right' }, [
          el(
            'button',
            {
              type: 'button',
              className: scannerMode === 'peeler' ? 'filter-pill is-active' : 'filter-pill',
              events: {
                click: () => store.setState({ scannerMode: 'peeler' }, 'quarantine'),
              },
            },
            [icon('sliders', 12), el('span', { text: 'Split Peeler' })]
          ),
          el(
            'button',
            {
              type: 'button',
              className: scannerMode === 'beam' ? 'filter-pill is-active' : 'filter-pill',
              events: {
                click: () => store.setState({ scannerMode: 'beam' }, 'quarantine'),
              },
            },
            [icon('eye', 12), el('span', { text: 'UV Beam' })]
          ),
          el(
            'button',
            {
              type: 'button',
              className: 'btn-secondary',
              dataset: { flipFocus: 'front' },
              events: {
                click: () => {
                  pendingFlipFocusTarget = 'back';
                  store.toggleFlipCard(flipKey);
                  store.setState({}, 'quarantine');
                },
              },
            },
            [icon('refresh-cw', 12), el('span', { text: 'File Metadata' })]
          ),
        ]),
      ]),

      peelerStage,
      uvSheet,

      // Risk Score Meter & Policy Rules Bar
      el('div', { className: 'gauges-grid mt-3' }, [
        el('div', { className: 'gauge-card' }, [
          el('div', { className: 'gauge-header' }, [
            el('span', { className: 'gauge-label', text: 'Risk assessment' }),
            el('span', { className: 'gauge-value', text: `${riskScore.toFixed(2)} / 1.00 (${detail.status})` }),
          ]),
          el('div', { className: 'gauge-track' }, [
            el('div', { className: 'gauge-fill fill-quarantine', cssVars: { '--pct': riskPct } }),
          ]),
        ]),
        el('div', { className: 'gauge-card' }, [
          el('div', { className: 'gauge-label', text: 'Security rules triggered' }),
          el(
            'div',
            { className: 'filter-pills' },
            rules.length
              ? rules.map((r) => el('span', { className: 'sticker-tag sticker-danger', text: r }))
              : [el('span', { className: 'sticker-tag sticker-safe', text: 'Isolated in subprocess' })]
          ),
        ]),
      ]),
    ]
  );

  // Back Face of 3D Inspector Card (Dot-Grid Obsidian SHA-256 Metadata)
  const backFace = el(
    'div',
    {
      className: 'flip-face-back bento-card dot-grid-obsidian',
      inert: !isFlipped,
    },
    [
      el('div', { className: 'stream-toolbar' }, [
        el('div', null, [
          el('div', { className: 'section-eyebrow', text: 'File fingerprint & provenance' }),
          el('h2', { className: 'editorial-h2', text: `Dossier: ${detail.artifact_id}` }),
        ]),
        el(
          'button',
          {
            type: 'button',
            className: 'btn-secondary',
            dataset: { flipFocus: 'back' },
            text: 'Back to X-Ray Inspector',
            events: {
              click: () => {
                pendingFlipFocusTarget = 'front';
                store.toggleFlipCard(flipKey);
                store.setState({}, 'quarantine');
              },
            },
          }
        ),
      ]),
      el('div', { className: 'gauge-card dot-grid-obsidian' }, [
        el('div', { className: 'mono', text: `Artifact ID : ${detail.artifact_id}` }),
        el('div', { className: 'mono', text: `File type   : ${detail.modality}` }),
        el('div', { className: 'mono', text: `Source      : ${detail.raw_metadata?.source_uri || ''}` }),
        el('div', { className: 'mono', text: `SHA-256     : ${detail.raw_metadata?.sha256 || ''}` }),
        el('div', { className: 'mono', text: `Received at : ${detail.raw_metadata?.ingested_at || ''}` }),
        el('div', { className: 'mono', text: `Reason      : ${detail.quarantine_reason || 'None'}` }),
      ]),
      el('pre', {
        className: 'bibtex-pre',
        text: detail.raw_metadata?.raw_preview_redacted || '(Redacted raw stream)',
      }),
    ]
  );

  return el('div', { className: 'flip-card-stage' }, [
    el('div', { className: isFlipped ? 'flip-card-inner is-flipped' : 'flip-card-inner' }, [frontFace, backFace]),
  ]);
}

function buildApprovalCard(appr, showToast) {
  const isPending = appr.status === 'PENDING';
  const stickerCls =
    appr.status === 'APPROVED' ? 'sticker-safe' : appr.status === 'REJECTED' ? 'sticker-danger' : 'sticker-warn';
  const statusLabel =
    appr.status === 'APPROVED'
      ? 'Approved (saved locally)'
      : appr.status === 'REJECTED'
      ? 'Rejected'
      : 'Waiting for you';

  const noteInput = el('input', {
    type: 'text',
    id: `approvalNote-${appr.approval_id}`,
    name: `approval_note_${appr.approval_id}`,
    className: 'control-select',
    placeholder: 'Add an optional note for the audit log...',
    'aria-label': 'Approval decision note',
    dataset: { approvalNoteId: appr.approval_id },
    value: approvalNoteDrafts.get(appr.approval_id) || '',
    disabled: !isPending,
    events: {
      input: (e) => approvalNoteDrafts.set(appr.approval_id, e.target.value),
    },
  });

  let approveBtn = null;
  let rejectBtn = null;
  let submitting = false;

  const decideHandler = async (decision) => {
    if (submitting) return;
    submitting = true;
    if (approveBtn) approveBtn.disabled = true;
    if (rejectBtn) rejectBtn.disabled = true;
    noteInput.disabled = true;

    try {
      const noteText = approvalNoteDrafts.get(appr.approval_id) || noteInput.value || '';
      const updated = await api.decideApproval(appr.approval_id, decision, noteText);
      if (updated) {
        approvalNoteDrafts.delete(appr.approval_id);
        playSoundTick(decision === 'APPROVE' ? 'approve' : 'quarantine');
        showToast(
          decision === 'APPROVE'
            ? `Approved — saved safe draft to ${updated.execution_artifact_path || 'local outbox'}`
            : `Rejected request ${appr.approval_id}`
        );
        const freshList = await api.listApprovals();
        if (freshList !== null) store.setState({ approvalsList: freshList }, 'quarantine');
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        const freshList = await api.listApprovals().catch(() => null);
        if (freshList !== null) store.setState({ approvalsList: freshList }, 'quarantine');
      }
      showToast(`Could not record decision: ${err.message}`);
      submitting = false;
      if (approveBtn) approveBtn.disabled = false;
      if (rejectBtn) rejectBtn.disabled = false;
      noteInput.disabled = false;
    }
  };

  if (isPending) {
    approveBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn-pill',
        events: { click: () => decideHandler('APPROVE') },
      },
      [icon('check', 13), el('span', { text: 'Approve & Save Draft' })]
    );
    rejectBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn-secondary',
        events: { click: () => decideHandler('REJECT') },
      },
      [icon('x', 13), el('span', { text: 'Reject' })]
    );
  }

  const slipStatusCls =
    appr.status === 'APPROVED'
      ? 'decision-slip slip-approved'
      : appr.status === 'REJECTED'
      ? 'decision-slip slip-rejected'
      : 'decision-slip';

  return el('div', { className: slipStatusCls }, [
    el('div', { className: 'stream-toolbar' }, [
      el('div', { className: 'stream-row-left' }, [
        el('div', { className: 'ic-squircle mod-email' }, [icon('lock', 17)]),
        el('div', null, [
          el('div', { className: 'section-eyebrow', text: 'ARCHIVAL DECISION SLIP' }),
          el('div', {
            className: 'stream-row-title',
            text: `${appr.proposed_action || appr.tool_name}`,
          }),
        ]),
      ]),
      el('span', {
        className: `sticker-tag ${stickerCls}`,
        text: statusLabel,
      }),
    ]),

    el('div', { className: 'decision-slip-grid' }, [
      el('div', null, [
        el('div', { className: 'section-eyebrow', text: 'Finding ID' }),
        el('div', { className: 'mono mt-1', text: appr.approval_id }),
      ]),
      el('div', null, [
        el('div', { className: 'section-eyebrow', text: 'Source Artifact' }),
        el('div', { className: 'mono mt-1', text: appr.artifact_id || 'patrol' }),
      ]),
      el('div', null, [
        el('div', { className: 'section-eyebrow', text: 'Proposed Handling' }),
        el('div', { className: 'mono mt-1', text: appr.tool_name }),
      ]),
    ]),

    el('div', { text: `Finding evidence: ${appr.rationale || 'External side effect requires explicit human authorization.'}` }),

    el('pre', {
      className: 'bibtex-pre',
      text: JSON.stringify(appr.payload || {}, null, 2),
    }),

    // Safe-Mode Execution Receipt Drawer (shown immediately after human APPROVE or REJECT!)
    appr.execution_artifact_path || appr.audit_seq !== null
      ? el('div', { className: 'gauge-card dot-grid-obsidian' }, [
          el('div', { className: 'mono', text: `Decision record (${appr.execution_status || statusLabel})` }),
          el('div', {
            className: 'mono',
            text: `Handling record: ${appr.execution_artifact_path || 'Fragment remains contained (rejected)'}`,
          }),
          el('div', {
            className: 'mono',
            text: `Audit entry #${appr.audit_seq ?? 'n/a'} · Recorded by ${appr.decided_by || 'operator'}`,
          }),
        ])
      : null,

    isPending ? el('div', { className: 'subbar-left' }, [noteInput, approveBtn, rejectBtn]) : null,
  ]);
}
