/**
 * LitSentinel Tab 3: Interactive Living Vault Workbench (`frontend/js/vault.js`)
 *
 * Signature Elements:
 * 1. Bespoke Editorial Hero ("Living Library & Retracted Citation Lineage") + live KPI strip.
 * 2. 4 Sub-Tabs backed by `GET /api/v1/vault/overview` & `/api/v1/vault/digest/latest`:
 *    - Integrity Radar: Retroactive Zombie-Citation Contagion Map, `inert`-safe CSS Grid Contradiction Accordions,
 *      and Vault Papers ledger.
 *    - `references.bib`: Pure-JS DOM `<span>` tokenizer (`textContent` only) + Copy & Download `.bib`.
 *    - Deadlines: Split-Flap Chrono-Collision Board whenever conflicting dates appear + `safeUrl()` links + `.ics` export.
 *    - Morning Digest: Print-grade editorial briefing rendered from structured JSON (zero HTML Markdown parsing) + `.md` export.
 * 3. Chapter 3 -> Chapter 4 visual bridge leading into Audit Replay.
 */

import { el, clearNode, icon, safeLink, svgEl } from './dom.js';
import { store } from './store.js';

function addCrosshairs(card) {
  return card;
}

/**
 * Bespoke inline SVG centerpiece for Chapter 3: "The Living Library & Citation Lineage Web"
 * 100% via `document.createElementNS` (zero external assets, zero innerHTML, strict-CSP safe).
 * Visual story:
 * - Left: A Retracted Ancestor paper node emits a pulsing red lineage thread into your vault.
 * - Center: Affected paper card (flagged with contradiction/retraction ring) vs Clean verified paper (emerald seal).
 * - Right: Compiled morning exports — BibTeX slip, Calendar deadline card, and Morning Briefing sheet.
 */
function buildCitationLineageSvg() {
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
        'Editorial citation lineage illustration showing a retracted ancestor study traced to a downstream vault paper while clean verified papers compile into BibTeX, calendar deadlines, and a morning briefing',
    },
    [
      s('g', {}, gridLines),

      // Retracted Ancestor Node (left)
      s('g', {}, [
        s('rect', {
          x: '16',
          y: '46',
          width: '104',
          height: '76',
          rx: '6',
          fill: 'var(--bg-obsidian)',
          stroke: 'var(--signal-danger)',
          'stroke-width': '1.6',
        }),
        s('circle', { cx: '32', cy: '64', r: '5', fill: 'var(--signal-danger)' }),
        s('line', { x1: '43', y1: '64', x2: '104', y2: '64', stroke: '#F2EFE9', 'stroke-width': '2' }),
        s('line', { x1: '28', y1: '82', x2: '106', y2: '82', stroke: '#FCA5A5', 'stroke-width': '1.6' }),
        s('line', { x1: '28', y1: '94', x2: '86', y2: '94', stroke: '#E2E8F0', 'stroke-opacity': '0.5', 'stroke-width': '1.5' }),
        s('line', { x1: '28', y1: '106', x2: '72', y2: '106', stroke: '#E2E8F0', 'stroke-opacity': '0.35', 'stroke-width': '1.5' }),
      ]),

      // Contagion Thread -> Affected Vault Paper (top-center)
      s('path', {
        d: 'M 120 84 C 142 84, 144 84, 166 84',
        fill: 'none',
        stroke: 'var(--signal-danger)',
        'stroke-width': '2',
        class: 'hero-citation-thread',
      }),
      s('polygon', { points: '162,79 171,84 162,89', fill: 'var(--signal-danger)' }),

      // Vault Paper 1 (Affected by retracted citation)
      s('g', {}, [
        s('rect', {
          x: '172',
          y: '40',
          width: '112',
          height: '86',
          rx: '6',
          fill: 'var(--bg-surface)',
          stroke: 'var(--ink-primary)',
          'stroke-width': '1.3',
        }),
        s('rect', { x: '184', y: '54', width: '52', height: '10', rx: '3', fill: 'var(--signal-danger-wash)', stroke: 'var(--signal-danger)', 'stroke-width': '1' }),
        s('line', { x1: '184', y1: '78', x2: '270', y2: '78', stroke: 'var(--ink-primary)', 'stroke-width': '2' }),
        s('line', { x1: '184', y1: '90', x2: '254', y2: '90', stroke: 'var(--ink-secondary)', 'stroke-opacity': '0.4', 'stroke-width': '1.8' }),
        s('line', { x1: '184', y1: '102', x2: '238', y2: '102', stroke: 'var(--ink-secondary)', 'stroke-opacity': '0.4', 'stroke-width': '1.8' }),
        s('line', { x1: '184', y1: '114', x2: '262', y2: '114', stroke: 'var(--signal-warn)', 'stroke-width': '1.8' }),
      ]),

      // Contradiction vertical link between Paper 1 and Paper 2
      s('line', {
        x1: '228',
        y1: '126',
        x2: '228',
        y2: '154',
        stroke: 'var(--signal-warn)',
        'stroke-width': '1.8',
        'stroke-dasharray': '3 3',
      }),
      s('circle', { cx: '228', cy: '140', r: '6', fill: 'var(--signal-warn-wash)', stroke: 'var(--signal-warn)', 'stroke-width': '1.3' }),

      // Vault Paper 2 (Verified follow-up paper, bottom-center)
      s('g', {}, [
        s('rect', {
          x: '172',
          y: '154',
          width: '112',
          height: '76',
          rx: '6',
          fill: 'var(--bg-surface)',
          stroke: 'var(--signal-safe)',
          'stroke-width': '1.4',
        }),
        s('circle', { cx: '188', cy: '172', r: '7', fill: 'var(--signal-safe-wash)', stroke: 'var(--signal-safe)', 'stroke-width': '1.3' }),
        s('polyline', {
          points: '185,172 187.2,174.2 191.5,169.8',
          fill: 'none',
          stroke: 'var(--signal-safe)',
          'stroke-width': '1.6',
          'stroke-linecap': 'round',
          'stroke-linejoin': 'round',
        }),
        s('line', { x1: '202', y1: '172', x2: '270', y2: '172', stroke: 'var(--ink-primary)', 'stroke-width': '2' }),
        s('line', { x1: '184', y1: '190', x2: '266', y2: '190', stroke: 'var(--ink-secondary)', 'stroke-opacity': '0.4', 'stroke-width': '1.8' }),
        s('line', { x1: '184', y1: '202', x2: '246', y2: '202', stroke: 'var(--ink-secondary)', 'stroke-opacity': '0.4', 'stroke-width': '1.8' }),
        s('line', { x1: '184', y1: '214', x2: '224', y2: '214', stroke: 'var(--ink-secondary)', 'stroke-opacity': '0.3', 'stroke-width': '1.8' }),
      ]),

      // Connecting branches to Compiled Morning Exports (right column)
      s('path', { d: 'M 284 74 C 304 74, 304 60, 322 60', fill: 'none', stroke: 'var(--border-strong)', 'stroke-width': '1.5' }),
      s('path', { d: 'M 284 140 L 322 140', fill: 'none', stroke: 'var(--border-strong)', 'stroke-width': '1.5' }),
      s('path', { d: 'M 284 194 C 304 194, 304 206, 322 206', fill: 'none', stroke: 'var(--border-strong)', 'stroke-width': '1.5' }),

      // Export 1: BibTeX Citation Card (top-right)
      s('g', {}, [
        s('rect', { x: '324', y: '34', width: '98', height: '52', rx: '6', fill: 'var(--bg-subtle)', stroke: 'var(--border-strong)', 'stroke-width': '1.2' }),
        s('rect', { x: '334', y: '44', width: '34', height: '7', rx: '2', fill: 'var(--accent)' }),
        s('line', { x1: '334', y1: '60', x2: '408', y2: '60', stroke: 'var(--ink-secondary)', 'stroke-opacity': '0.45', 'stroke-width': '1.8' }),
        s('line', { x1: '334', y1: '70', x2: '390', y2: '70', stroke: 'var(--ink-secondary)', 'stroke-opacity': '0.35', 'stroke-width': '1.8' }),
      ]),

      // Export 2: Split-Flap Calendar Card (middle-right)
      s('g', {}, [
        s('rect', { x: '324', y: '104', width: '98', height: '56', rx: '6', fill: 'var(--bg-surface)', stroke: 'var(--signal-warn)', 'stroke-width': '1.3' }),
        s('rect', { x: '334', y: '114', width: '30', height: '36', rx: '4', fill: 'var(--bg-obsidian)' }),
        s('line', { x1: '334', y1: '132', x2: '364', y2: '132', stroke: 'rgba(255,255,255,0.22)', 'stroke-width': '1' }),
        s('line', { x1: '342', y1: '125', x2: '356', y2: '125', stroke: '#F2EFE9', 'stroke-width': '2' }),
        s('line', { x1: '344', y1: '141', x2: '354', y2: '141', stroke: '#FCD34D', 'stroke-width': '2.4' }),
        s('line', { x1: '372', y1: '124', x2: '412', y2: '124', stroke: 'var(--ink-primary)', 'stroke-width': '2' }),
        s('line', { x1: '372', y1: '136', x2: '404', y2: '136', stroke: 'var(--signal-warn)', 'stroke-width': '1.8' }),
      ]),

      // Export 3: Morning Briefing Sheet (bottom-right)
      s('g', {}, [
        s('rect', { x: '324', y: '176', width: '98', height: '54', rx: '6', fill: 'var(--bg-surface)', stroke: 'var(--ink-primary)', 'stroke-width': '1.2' }),
        s('line', { x1: '334', y1: '190', x2: '408', y2: '190', stroke: 'var(--ink-primary)', 'stroke-width': '2' }),
        s('line', { x1: '334', y1: '202', x2: '402', y2: '202', stroke: 'var(--ink-secondary)', 'stroke-opacity': '0.4', 'stroke-width': '1.8' }),
        s('line', { x1: '334', y1: '214', x2: '382', y2: '214', stroke: 'var(--signal-safe)', 'stroke-width': '1.8' }),
      ]),
    ]
  );
}

/**
 * Render Tab 3: Living Vault Workbench.
 * @param {HTMLElement} container
 * @param {(msg: string) => void} showToast
 * @param {(tabId: string) => void} [onNavigateTab]
 */
export function renderVaultTab(container, showToast, onNavigateTab) {
  clearNode(container);
  const state = store.getState();
  const sub = state.vaultSubTab || 'integrity';
  const ov = state.vaultOverview || {};

  const papersCount = (ov.papers || []).length;
  const alertsCount = (ov.retraction_alerts || []).length;
  const contradictionsCount = (ov.contradictions || []).length;
  const deadlinesCount = (ov.deadlines || []).length;

  // 0. Editorial Storytelling Hero Masthead + Bespoke Citation Lineage SVG
  const artCaption =
    papersCount > 0
      ? `${papersCount} paper${papersCount === 1 ? '' : 's'} indexed · ${alertsCount} citation alert${alertsCount === 1 ? '' : 's'}`
      : 'Ready to index verified research';

  const editorialHero = el('section', { className: 'editorial-hero-magazine' }, [
    el('div', { className: 'magazine-top-grid' }, [
      el('div', null, [
        el('div', { className: 'hero-kicker' }, [
          icon('book-open', 13),
          el('span', { text: 'Step 3 of 4 · Living Vault' }),
        ]),
        el('h1', { className: 'hero-display-headline' }, [
          el('span', { text: 'Your research library, ' }),
          el('span', { className: 'headline-medallion medallion-emerald', 'aria-hidden': 'true' }, [icon('book-open', 17)]),
          el('strong', { text: ' checked and ready ' }),
          el('span', { className: 'headline-medallion medallion-amber', 'aria-hidden': 'true' }, [icon('calendar', 17)]),
          el('strong', { text: ' for the morning.' }),
        ]),
        el('p', {
          className: 'hero-story-lead',
          text: 'Papers that pass inspection are stored here with verified verbatim quotes, clean BibTeX entries, and conference deadlines. Whenever a cited study is retracted, LitSentinel traces every affected paper and claim automatically.',
        }),
      ]),
      el('figure', { className: 'hero-art-stage' }, [
        buildCitationLineageSvg(),
        el('figcaption', { className: 'hero-art-caption' }, [
          el('span', { text: 'Citation lineage & morning exports' }),
          el('span', { text: artCaption }),
        ]),
      ]),
    ]),
    el('div', { className: 'hero-kpi-strip' }, [
      el('div', { className: 'hero-kpi-cell kpi-tile-safe' }, [
        el('div', { className: 'hero-kpi-num kpi-safe', text: String(papersCount).padStart(2, '0') }),
        el('div', { className: 'hero-kpi-label', text: 'Papers saved' }),
      ]),
      el('div', { className: 'hero-kpi-cell kpi-tile-danger' }, [
        el('div', { className: 'hero-kpi-num kpi-danger', text: String(alertsCount).padStart(2, '0') }),
        el('div', { className: 'hero-kpi-label', text: 'Retracted cites' }),
      ]),
      el('div', { className: 'hero-kpi-cell kpi-tile-warn' }, [
        el('div', { className: 'hero-kpi-num kpi-warn', text: String(contradictionsCount).padStart(2, '0') }),
        el('div', { className: 'hero-kpi-label', text: 'Contradictions' }),
      ]),
      el('div', { className: 'hero-kpi-cell kpi-tile-cobalt' }, [
        el('div', { className: 'hero-kpi-num kpi-cobalt', text: String(deadlinesCount).padStart(2, '0') }),
        el('div', { className: 'hero-kpi-label', text: 'Deadlines tracked' }),
      ]),
    ]),
  ]);

  // Sub-Tab Switcher Bar (Clean single row on 1280px+)
  const subTabs = [
    { id: 'integrity', label: `Integrity Radar (${alertsCount + contradictionsCount})` },
    { id: 'bibtex', label: `references.bib (${papersCount})` },
    { id: 'deadlines', label: `Deadlines (${deadlinesCount})` },
    { id: 'digest', label: 'Morning Briefing' },
  ];

  const subBar = el('div', { className: 'mission-subbar' }, [
    el(
      'div',
      { className: 'filter-pills', role: 'tablist' },
      subTabs.map((t) =>
        el('button', {
          type: 'button',
          role: 'tab',
          'aria-selected': sub === t.id ? 'true' : 'false',
          className: sub === t.id ? 'filter-pill is-active' : 'filter-pill',
          text: t.label,
          events: {
            click: () => store.setState({ vaultSubTab: t.id }, 'vault'),
          },
        })
      )
    ),
    el('div', { className: 'subbar-right' }, [
      el(
        'a',
        {
          href: '/api/v1/vault/export/bibtex',
          className: 'btn-secondary',
          download: 'references.bib',
        },
        [icon('download', 12), el('span', { text: '.bib' })]
      ),
      el(
        'a',
        {
          href: '/api/v1/vault/export/ics',
          className: 'btn-secondary',
          download: 'deadlines.ics',
        },
        [icon('download', 12), el('span', { text: '.ics' })]
      ),
      el(
        'a',
        {
          href: '/api/v1/vault/export/digest',
          className: 'btn-secondary',
          download: 'morning_digest.md',
        },
        [icon('download', 12), el('span', { text: '.md' })]
      ),
    ]),
  ]);

  // Chapter 3 -> Chapter 4 Visual Journey Bridge
  const nextChapterBridge = el('div', { className: 'chapter-bridge' }, [
    el('div', { className: 'chapter-bridge-copy' }, [
      el('span', { className: 'chapter-bridge-step', text: 'Next · Step 4 of 4' }),
      el('span', {
        className: 'chapter-bridge-title',
        text: 'Replay every step LitSentinel took and test the tamper-evident SHA-256 audit chain.',
      }),
    ]),
    el(
      'button',
      {
        type: 'button',
        className: 'btn-pill',
        events: { click: () => onNavigateTab && onNavigateTab('replay') },
      },
      [el('span', { text: 'Open Audit Replay' }), icon('arrow-right', 13)]
    ),
  ]);

  container.appendChild(editorialHero);
  container.appendChild(subBar);

  if (sub === 'integrity') {
    container.appendChild(buildIntegrityRadarView(ov));
  } else if (sub === 'bibtex') {
    container.appendChild(buildBibtexViewer(ov.bibtex || '', showToast));
  } else if (sub === 'deadlines') {
    container.appendChild(buildDeadlinesView(ov.deadlines || []));
  } else {
    container.appendChild(buildMorningDigestView(state.latestDigest, ov));
  }

  container.appendChild(nextChapterBridge);
}

/**
 * Sub-Tab 1: Integrity Radar (Retroactive Zombie-Citation Contagion Map + Contradiction Accordions + Vault Papers).
 */
function buildIntegrityRadarView(ov) {
  const alerts = ov.retraction_alerts || [];
  const blastList = ov.blast_radius || [];
  const contradictions = ov.contradictions || [];
  const papers = ov.papers || [];

  // A. Retroactive Zombie-Citation Contagion Map & Blast Radius Cards
  const contagionCards = alerts.length
    ? alerts.map((al) => {
        const citedDoiNorm = String(al.cited_doi || '').trim().toLowerCase();
        const citedTitleNorm = String(al.cited_title || '').trim().toLowerCase();
        // Guard against empty-string DOI collision on no-DOI papers (MAJOR-7)
        const matchingBlast =
          blastList.find((b) => {
            const bDoi = String(b.retracted_doi || '').trim().toLowerCase();
            if (citedDoiNorm && bDoi) return bDoi === citedDoiNorm;
            const bTitle = String(b.retracted_title || '').trim().toLowerCase();
            if (citedTitleNorm && bTitle && bTitle === citedTitleNorm) return true;
            return Array.isArray(b.affected_papers) && b.affected_papers.includes(al.citekey);
          }) || { affected_papers: [al.citekey], affected_claims_count: 1 };

        const arrowSvg = svgEl('svg', { width: '130', height: '24', viewBox: '0 0 130 24' }, [
          svgEl('line', {
            x1: '4',
            y1: '12',
            x2: '118',
            y2: '12',
            stroke: '#DC2626',
            'stroke-width': '2.5',
            class: 'contagion-line',
          }),
          svgEl('polygon', { points: '116,6 128,12 116,18', fill: '#DC2626' }),
        ]);

        const detectionLabel =
          al.detected_via === 'retroactive_sweep' ? 'Caught retroactively' : 'Retracted citation';

        return el('div', { className: 'gauge-card contagion-spotlight-card' }, [
          el('div', { className: 'stream-toolbar' }, [
            el('div', null, [
              el('div', {
                className: 'mono',
                text: `Confirmed via ${al.retraction_source || 'authoritative registry'} · ${
                  al.detected_via === 'retroactive_sweep'
                    ? 'retroactive vault sweep'
                    : al.detected_via || 'citation check'
                }`,
              }),
              el('h3', {
                className: 'editorial-h2',
                text: `“${al.paper_title || al.citekey}” cites retracted study “${al.cited_title}”`,
              }),
            ]),
            el(
              'span',
              {
                className: 'sticker-tag sticker-danger',
              },
              [
                icon(al.detected_via === 'retroactive_sweep' ? 'zap' : 'alert-triangle', 12),
                el('span', { text: detectionLabel }),
              ]
            ),
          ]),

          // Visual 3-Node Contagion Flowchart
          el('div', { className: 'mission-top-grid' }, [
            el('div', { className: 'gauge-card dot-grid-obsidian' }, [
              el('div', { className: 'section-eyebrow', text: 'Retracted study' }),
              el('div', { className: 'stream-row-title', text: al.cited_title || 'Retracted Study' }),
              el('div', { className: 'mono', text: `DOI: ${al.cited_doi || 'n/a'}` }),
              el('div', { className: 'mono', text: `Reason: ${al.retraction_reason || 'Confirmed by retraction registry'}` }),
            ]),
            el('div', { className: 'radar-scope-box' }, [
              el('div', null, [
                el('div', { className: 'mono', text: 'Downstream impact' }),
                arrowSvg,
                el('div', { className: 'mono', text: 'Traced across vault references' }),
              ]),
              el('div', { className: 'radar-stats-list' }, [
                el('div', { className: 'radar-stat-pill' }, [
                  el('span', { text: 'Affected vault paper' }),
                  el('span', { className: 'mono', text: al.citekey }),
                ]),
                el('div', { className: 'radar-stat-pill' }, [
                  el('span', { text: 'All affected papers' }),
                  el('span', { className: 'mono', text: (matchingBlast.affected_papers || [al.citekey]).join(', ') }),
                ]),
                el('div', { className: 'radar-stat-pill' }, [
                  el('span', { text: 'Affected verified claims' }),
                  el('span', { className: 'mono', text: `${matchingBlast.affected_claims_count || 0} claims` }),
                ]),
              ]),
            ]),
          ]),
        ]);
      })
    : [
        el('div', { className: 'gauge-card' }, [
          el('div', {
            className: 'mono',
            text: 'No retracted citations flagged yet. Run a patrol to watch LitSentinel back-flag papers that cite newly retracted work.',
          }),
        ]),
      ];

  const zombieSection = addCrosshairs(
    el('div', { className: 'bento-card' }, [
      el('div', { className: 'stream-toolbar' }, [
        el('div', null, [
          el('h2', { className: 'editorial-h2' }, [
            el('span', { text: 'Retracted citations & ' }),
            el('span', { className: 'editorial-serif', text: 'affected papers' }),
          ]),
          el('p', {
            className: 'mono',
            text: 'Checked against authoritative registries and swept backward across everything already in your vault.',
          }),
        ]),
        el('span', { className: alerts.length > 0 ? 'sticker-tag sticker-danger' : 'sticker-tag sticker-safe', text: `${alerts.length} alert${alerts.length === 1 ? '' : 's'}` }),
      ]),
      el('div', { className: 'tab-panel' }, contagionCards),
    ])
  );

      // B. Silky CSS Grid Smooth-Accordion Relation Sub-Cards (`inert` on collapsed panels!)
  const contradictionNodes = contradictions.length
    ? contradictions.map((c) => {
        const relType = String(c.relation_type || 'CONTRADICTS').toUpperCase();
        const relMeta =
          relType === 'CONFIRMS'
            ? { stickerCls: 'sticker-safe', badge: 'Confirms', verb: 'confirms' }
            : relType === 'SUPERSEDES'
            ? { stickerCls: 'sticker-cobalt', badge: 'Supersedes', verb: 'supersedes' }
            : { stickerCls: 'sticker-warn', badge: 'Contradiction', verb: 'conflicts with' };
        const accId = `contradiction-${c.relation_id}`;
        const isOpen = store.openAccordions.has(accId);

        const bodyPanel = el(
          'div',
          {
            className: 'accordion-grid-wrap',
            inert: !isOpen,
          },
          [
            el('div', { className: 'accordion-inner' }, [
              el('div', { className: 'gauges-grid p-3' }, [
                el('div', { className: 'gauge-card claim-pane-existing' }, [
                  el('div', { className: 'gauge-header' }, [
                    el('span', { className: 'gauge-label', text: `Earlier claim · ${c.existing_citekey}` }),
                    el('span', { className: 'sticker-tag sticker-cobalt', text: `p. ${c.existing_page || '?'}` }),
                  ]),
                  el('div', { text: c.existing_claim || '' }),
                  el('blockquote', {
                    className: 'quote-callout',
                    text: `“${c.existing_quote || ''}”`,
                  }),
                ]),
                el('div', { className: 'gauge-card claim-pane-new' }, [
                  el('div', { className: 'gauge-header' }, [
                    el('span', { className: 'gauge-label', text: `Newer claim · ${c.new_citekey}` }),
                    el('span', { className: 'sticker-tag sticker-danger', text: `p. ${c.new_page || '?'}` }),
                  ]),
                  el('div', { text: c.new_claim || '' }),
                  el('blockquote', {
                    className: 'quote-callout',
                    text: `“${c.new_quote || ''}”`,
                  }),
                ]),
              ]),
              el('div', {
                className: 'mono p-3',
                text: `Why this was flagged: ${c.rationale || 'Verified metric or polarity divergence between papers.'}`,
              }),
            ]),
          ]
        );

        const triggerBtn = el(
          'button',
          {
            type: 'button',
            className: 'accordion-trigger',
            'aria-expanded': isOpen ? 'true' : 'false',
            events: {
              click: () => {
                const nowOpen = store.toggleAccordion(accId);
                itemNode.classList.toggle('is-open', nowOpen);
                triggerBtn.setAttribute('aria-expanded', nowOpen ? 'true' : 'false');
                if (nowOpen) {
                  bodyPanel.removeAttribute('inert');
                  bodyPanel.inert = false;
                } else {
                  bodyPanel.setAttribute('inert', '');
                  bodyPanel.inert = true;
                }
              },
            },
          },
          [
            el('div', { className: 'stream-row-left' }, [
              el('span', { className: `sticker-tag ${relMeta.stickerCls}`, text: relMeta.badge }),
              el('div', null, [
                el('div', {
                  className: 'stream-row-title',
                  text: `${c.new_citekey} ${relMeta.verb} ${c.existing_citekey}`,
                }),
                el('div', {
                  className: 'stream-row-summary',
                  text: c.rationale || 'Expand to compare the exact verified quotes side by side.',
                }),
              ]),
            ]),
            el('span', { className: 'accordion-plus' }, [icon('plus', 14)]),
          ]
        );

        const itemNode = el(
          'div',
          {
            className: isOpen ? 'accordion-item is-open' : 'accordion-item',
          },
          [triggerBtn, bodyPanel]
        );

        return itemNode;
      })
    : [
        el('div', { className: 'gauge-card' }, [
          el('div', {
            className: 'mono',
            text: 'No conflicting claims found between papers yet.',
          }),
        ]),
      ];

  const contradictionsSection = addCrosshairs(
    el('div', { className: 'bento-card' }, [
      el('div', { className: 'stream-toolbar' }, [
        el('div', null, [
          el('h2', { className: 'editorial-h2', text: 'Conflicting claims across papers' }),
          el('p', {
            className: 'mono',
            text: 'Every quote below is verified word-for-word against the source PDF before being saved.',
          }),
        ]),
        el('span', { className: 'sticker-tag sticker-warn', text: `${contradictions.length} found` }),
      ]),
      el('div', { className: 'tab-panel' }, contradictionNodes),
    ])
  );

  // C. Ingested Vault Papers Ledger
  const paperRows = papers.length
    ? papers.map((p) => {
        const hasZombie = Number(p.zombie_citations_count || 0) > 0;
        const rStatus = String(p.retraction_status || 'UNKNOWN').toUpperCase();
        const isSevere = hasZombie || rStatus === 'RETRACTED' || rStatus === 'EXPRESSION_OF_CONCERN';

        let stickerCls = 'sticker-cobalt';
        let statusText =
          p.verification_confidence === 'unverified' ? 'Unverified (offline)' : 'No local retraction match';
        if (hasZombie) {
          stickerCls = 'sticker-danger';
          statusText = `Cites retracted (${p.zombie_citations_count})`;
        } else if (rStatus === 'RETRACTED') {
          stickerCls = 'sticker-danger';
          statusText = 'Retracted';
        } else if (rStatus === 'EXPRESSION_OF_CONCERN') {
          stickerCls = 'sticker-warn';
          statusText = 'Expression of concern';
        } else if (rStatus === 'CORRECTION') {
          stickerCls = 'sticker-warn';
          statusText = 'Correction issued';
        } else if (rStatus === 'CLEAN') {
          stickerCls = 'sticker-safe';
          statusText = 'Verified clean';
        }

        return el('div', { className: isSevere ? 'gauge-card contagion-spotlight-card' : 'gauge-card' }, [
          el('div', { className: 'stream-toolbar' }, [
            el('div', null, [
              el('div', { className: 'mono', text: `${p.citekey} · ${p.year || ''} · ${p.venue || 'Preprint'}` }),
              el('div', { className: 'stream-row-title', text: p.title }),
              el('div', { className: 'mono', text: `Authors: ${(p.authors || []).join(', ')}` }),
            ]),
            el('span', { className: `sticker-tag ${stickerCls}`, text: statusText }),
          ]),
          el('div', { className: 'subbar-left' }, [
            p.doi
              ? safeLink(`https://doi.org/${encodeURI(String(p.doi).trim())}`, `DOI: ${p.doi}`)
              : el('span', { className: 'mono', text: 'No printed DOI' }),
            p.arxiv_id
              ? safeLink(`https://arxiv.org/abs/${encodeURIComponent(String(p.arxiv_id).trim())}`, `arXiv:${p.arxiv_id}`)
              : null,
            el('span', { className: 'mono', text: `Note: ${p.markdown_path || ''}` }),
          ]),
        ]);
      })
    : [
        el('div', { className: 'gauge-card' }, [
          el('div', { className: 'mono', text: 'No papers saved yet. Run a patrol to populate your vault.' }),
        ]),
      ];

  const papersSection = addCrosshairs(
    el('div', { className: 'bento-card' }, [
      el('div', { className: 'stream-toolbar' }, [
        el('div', null, [
          el('h2', { className: 'editorial-h2', text: `Saved papers (${papers.length})` }),
          el('p', { className: 'mono', text: 'Each paper is cross-checked against Crossref, Retraction Watch, and arXiv.' }),
        ]),
      ]),
      el('div', { className: 'gauges-grid' }, paperRows),
    ])
  );

  return el('div', { className: 'tab-panel' }, [zombieSection, contradictionsSection, papersSection]);
}

/**
 * Sub-Tab 2: Pure-JS DOM `<span>` Tokenizer for `references.bib` (`textContent` only!).
 */
function buildBibtexViewer(rawBibtex, showToast) {
  const pre = el('pre', { className: 'bibtex-pre' });
  const lines = String(rawBibtex || '% references.bib is empty right now. Run a patrol to generate clean BibTeX entries.').split('\n');

  lines.forEach((line, idx) => {
    if (idx > 0) pre.appendChild(document.createTextNode('\n'));
    const trimmed = line.trim();

    if (trimmed.startsWith('%')) {
      pre.appendChild(el('span', { className: 'bib-comment-warn', text: line }));
    } else if (/^@[a-zA-Z]+\s*\{/.test(trimmed)) {
      const braceIdx = line.indexOf('{');
      const typePart = line.slice(0, braceIdx + 1);
      const keyPart = line.slice(braceIdx + 1);
      pre.appendChild(el('span', { className: 'bib-entry-type', text: typePart }));
      pre.appendChild(el('span', { className: 'bib-citekey', text: keyPart }));
    } else if (line.includes('=')) {
      const eqIdx = line.indexOf('=');
      const fieldKey = line.slice(0, eqIdx + 1);
      const fieldVal = line.slice(eqIdx + 1);
      pre.appendChild(el('span', { className: 'bib-field-key', text: fieldKey }));
      pre.appendChild(el('span', { className: 'bib-field-val', text: fieldVal }));
    } else {
      pre.appendChild(document.createTextNode(line));
    }
  });

  return addCrosshairs(
    el('div', { className: 'bento-card' }, [
      el('div', { className: 'stream-toolbar' }, [
        el('div', null, [
          el('h2', { className: 'editorial-h2', text: 'Clean BibTeX citations (references.bib)' }),
          el('p', {
            className: 'mono',
            text: 'Special characters are escaped automatically so untrusted papers cannot inject LaTeX commands.',
          }),
        ]),
        el('div', { className: 'subbar-right' }, [
          el(
            'button',
            {
              type: 'button',
              className: 'btn-pill',
              events: {
                click: async () => {
                  try {
                    await navigator.clipboard.writeText(rawBibtex || '');
                    showToast('Copied references.bib to clipboard');
                  } catch (_err) {
                    showToast('Clipboard copy unavailable');
                  }
                },
              },
            },
            [icon('copy', 13), el('span', { text: 'Copy BibTeX' })]
          ),
          el('a', {
            href: '/api/v1/vault/export/bibtex',
            className: 'btn-secondary',
            download: 'references.bib',
            text: 'Download .bib',
          }),
        ]),
      ]),
      pre,
    ])
  );
}

/**
 * Sub-Tab 3: Split-Flap Chrono-Collision Deadline Board (`CONFLICT_NEEDS_REVIEW` + `safeUrl()`).
 */
function buildDeadlinesView(deadlines) {
  const cards = deadlines.length
    ? deadlines.map((dl) => {
        const isConflict = dl.status === 'CONFLICT_NEEDS_REVIEW';
        const isAnomalous = dl.status === 'ANOMALOUS_DATE_NEEDS_REVIEW';
        const stickerCls = isConflict || isAnomalous ? 'sticker-warn' : 'sticker-safe';
        const statusLabel = isConflict
          ? 'Conflicting dates'
          : isAnomalous
          ? 'Unusual date'
          : 'Confirmed';
        const rawConflicts = Array.isArray(dl.conflict_details) ? dl.conflict_details : [];
        const conflicts = rawConflicts.filter((cf) => {
          const cfIso = cf.conflicting_deadline_iso || cf.deadline_iso;
          const cfArt = cf.conflicting_artifact_id || cf.source_artifact_id;
          return !(cfIso === dl.deadline_iso && (!cfArt || cfArt === dl.source_artifact_id));
        });

        const parts = String(dl.deadline_iso || '2027-01-01').split('-');
        const yrMonth = `${parts[0] || '2027'}-${parts[1] || '01'}`;
        const dayNum = parts[2] || '01';

        return el('div', { className: isConflict || isAnomalous ? 'gauge-card contagion-spotlight-card' : 'gauge-card' }, [
          el('div', { className: 'stream-toolbar' }, [
            el('div', null, [
              el('div', {
                className: 'mono',
                text: `${dl.canonical_event_slug} · Timezone: ${dl.timezone || 'UTC'}`,
              }),
              el('h3', { className: 'editorial-h2', text: dl.event_name }),
            ]),
            el('span', { className: `sticker-tag ${stickerCls}`, text: statusLabel }),
          ]),

          // Primary Split-Flap Row
          el('div', { className: 'gauges-grid' }, [
            el('div', { className: 'radar-scope-box' }, [
              el('div', { className: 'flap-date-badge' }, [
                el('div', { className: 'mono', text: yrMonth }),
                el('div', { className: 'editorial-h2', text: dayNum }),
              ]),
              el('div', null, [
                el('div', { className: 'mono', text: `Primary source: ${dl.source_artifact_id}` }),
                el('blockquote', { className: 'quote-callout', text: `“${dl.verbatim_quote || ''}”` }),
                dl.submission_url ? safeLink(dl.submission_url, dl.submission_url) : null,
              ]),
            ]),

            // Side-by-Side Colliding Sources whenever CONFLICT_NEEDS_REVIEW triggers!
            ...conflicts.map((cf) => {
              const cfParts = String(cf.conflicting_deadline_iso || cf.deadline_iso || '2027-01-28').split('-');
              return el('div', { className: 'radar-scope-box' }, [
                el('div', { className: 'flap-date-badge flap-conflict' }, [
                  el('div', { className: 'mono', text: `${cfParts[0] || '2027'}-${cfParts[1] || '01'}` }),
                  el('div', { className: 'editorial-h2', text: cfParts[2] || '28' }),
                ]),
                el('div', null, [
                  el('div', {
                    className: 'mono',
                    text:
                      cf.similarity !== undefined && cf.similarity !== null
                        ? `Conflicting source: ${cf.conflicting_artifact_id || cf.source_artifact_id || 'Cross-modal note'} (match ${Math.round(Number(cf.similarity) * 100)}%)`
                        : `Conflicting source: ${cf.conflicting_artifact_id || cf.source_artifact_id || 'Cross-modal note'}`,
                  }),
                  el('blockquote', {
                    className: 'quote-callout',
                    text: `“${cf.conflicting_quote || cf.verbatim_quote || ''}”`,
                  }),
                ]),
              ]);
            }),
          ]),
        ]);
      })
    : [
        el('div', { className: 'gauge-card' }, [
          el('div', { className: 'mono', text: 'No conference deadlines recorded yet.' }),
        ]),
      ];

  return addCrosshairs(
    el('div', { className: 'bento-card' }, [
      el('div', { className: 'stream-toolbar' }, [
        el('div', null, [
          el('h2', { className: 'editorial-h2', text: 'Conference deadlines & date conflicts' }),
          el('p', {
            className: 'mono',
            text: 'When an email and a seminar memo disagree on a deadline, both dates are placed side by side for you.',
          }),
        ]),
        el('a', {
          href: '/api/v1/vault/export/ics',
          className: 'btn-pill',
          download: 'deadlines.ics',
          text: 'Export calendar (.ics)',
        }),
      ]),
      el('div', { className: 'tab-panel' }, cards),
    ])
  );
}

/**
 * Sub-Tab 4: Print-Grade Structured JSON Morning Digest Reader (Zero HTML Markdown Parsing!).
 */
function buildMorningDigestView(digest, ov) {
  if (!digest || (!digest.generated_at && !(digest.sections || []).length)) {
    return addCrosshairs(
      el('div', { className: 'bento-card' }, [
        el('h2', { className: 'editorial-h2', text: 'No morning briefing generated yet' }),
        el('p', { className: 'mono', text: 'Finish a patrol from Mission Control to compile your overnight summary.' }),
      ])
    );
  }

  const cost = digest.cost_summary || {};
  const counts = digest.counts || ov.counts || {};
  const sections = Array.isArray(digest.sections) ? digest.sections : [];

  return addCrosshairs(
    el('div', { className: 'bento-card' }, [
      el('div', { className: 'stream-toolbar' }, [
        el('div', null, [
          el('div', {
            className: 'mono',
            text: `Generated ${digest.generated_at || 'after latest patrol'}`,
          }),
          el('h2', { className: 'editorial-h2' }, [
            el('span', { text: 'Your morning ' }),
            el('span', { className: 'editorial-serif', text: 'research briefing' }),
          ]),
        ]),
        el('div', { className: 'subbar-right' }, [
          el('span', {
            className: 'sticker-tag sticker-cobalt',
            text: `${cost.provider || 'offline'} · $${Number(cost.estimated_cost_usd || 0).toFixed(4)}`,
          }),
          el('a', {
            href: '/api/v1/vault/export/digest',
            className: 'btn-pill',
            download: 'morning_digest.md',
            text: 'Download .md',
          }),
        ]),
      ]),

      // Top Summary KPI Strip
      el('div', { className: 'gauges-grid' }, [
        el('div', { className: 'gauge-card' }, [
          el('div', { className: 'gauge-label', text: 'Library saved' }),
          el('div', { className: 'editorial-h2', text: `${counts.papers || 0} papers (${counts.artifacts || 0} items)` }),
        ]),
        el('div', { className: 'gauge-card' }, [
          el('div', { className: 'gauge-label', text: 'Integrity findings' }),
          el('div', {
            className: 'editorial-h2',
            text: `${counts.retraction_alerts || 0} retracted cites · ${counts.contradictions || 0} conflicts`,
          }),
        ]),
        el('div', { className: 'gauge-card' }, [
          el('div', { className: 'gauge-label', text: 'Security defense' }),
          el('div', { className: 'editorial-h2', text: `${counts.quarantined || 0} traps blocked` }),
        ]),
        el('div', { className: 'gauge-card' }, [
          el('div', { className: 'gauge-label', text: 'Calendar watch' }),
          el('div', { className: 'editorial-h2', text: `${counts.deadline_conflicts || 0} date conflicts (${counts.deadlines || 0} total)` }),
        ]),
      ]),

      // Structured JSON Sections
      el(
        'div',
        { className: 'tab-panel mt-3' },
        sections.map((sec) =>
          el('div', { className: 'gauge-card' }, [
            el('div', { className: 'stream-row-title', text: sec.heading || sec.title || 'Summary' }),
            Array.isArray(sec.items) && sec.items.length
              ? el(
                  'ul',
                  null,
                  sec.items.map((itemText) =>
                    el('li', {
                      text: typeof itemText === 'string' ? itemText : JSON.stringify(itemText),
                    })
                  )
                )
              : el('div', { className: 'mono', text: sec.body || 'Nothing to report in this section.' }),
          ])
        )
      ),
    ])
  );
}
