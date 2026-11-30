/**
 * LitSentinel Page 04: Manuscript Investigation (`frontend/js/pages/investigations.js`)
 *
 * Central 3-column investigation workspace:
 * - Left (collapsible): Document sections & finding indicators
 * - Center: White Manuscript Sheet with zoom/fit controls & highlighted passages
 * - Right: Contextual Investigation Panel (Findings | Evidence | Relationships | History)
 */

import { el, clearNode, setCssVar, icon, safeLink } from '../dom.js';
import { store } from '../store.js';
import { deriveManuscripts, deriveFindings, humanEventName } from '../model.js';

export function renderInvestigationsPage(container, ctx) {
  // Preserve viewer scroll position when re-rendering findings/selection
  const prevViewer = container.querySelector('.manuscript-sheet');
  const prevScrollTop = prevViewer ? prevViewer.scrollTop : 0;

  clearNode(container);
  const state = store.getState();
  const manuscripts = deriveManuscripts(state);
  const allFindings = deriveFindings(state);
  const ov = state.vaultOverview || {};

  if (!manuscripts.length) {
    container.appendChild(
      el('header', { className: 'page-header' }, [
        el('div', null, [
          el('h1', { className: 'page-title', text: 'Investigations' }),
          el('p', {
            className: 'page-subtitle',
            text: 'Read manuscripts alongside their findings, supporting evidence, and citation relationships.',
          }),
        ]),
      ])
    );
    container.appendChild(
      el('div', { className: 'empty-state-box' }, [
        el('h2', { className: 'empty-state-title', text: 'No manuscript open for investigation' }),
        el('p', {
          className: 'empty-state-desc',
          text: 'Upload a manuscript or run an inspection first. Processed manuscripts open here with inline highlights, linked citations, and an investigation trail.',
        }),
        el('button', {
          type: 'button',
          className: 'btn btn-primary mt-2',
          text: 'Go to Upload & Setup',
          events: { click: () => ctx.navigate('upload') },
        }),
      ])
    );
    return;
  }

  // Pick selected manuscript cleanly
  const activeMs =
    manuscripts.find((m) => m.citekey === state.selectedPaperCitekey) || manuscripts[0];
  const msFindings = allFindings.filter(
    (f) => f.manuscriptId === activeMs.citekey || (f.raw && f.raw.existing_citekey === activeMs.citekey)
  );
  const activeFinding =
    msFindings.find((f) => f.key === state.selectedFindingKey) || msFindings[0] || null;

  const contradictions = (ov.contradictions || []).filter(
    (c) => c.new_citekey === activeMs.citekey || c.existing_citekey === activeMs.citekey
  );
  const alerts = (ov.retraction_alerts || []).filter((a) => a.citekey === activeMs.citekey);

  // Compact Header with Manuscript Selector, Status, Export Report, and Integrity Chain Jump
  const msSelector = el(
    'select',
    {
      id: 'invManuscriptSelect',
      name: 'investigation_manuscript',
      className: 'field-select',
      'aria-label': 'Switch active manuscript',
      events: {
        change: (e) =>
          store.setState({ selectedPaperCitekey: e.target.value, selectedFindingKey: null }, 'investigations'),
      },
    },
    manuscripts.map((m) =>
      el('option', {
        value: m.citekey,
        selected: m.citekey === activeMs.citekey,
        text: `${m.title.slice(0, 64)} (${m.citekey})`,
      })
    )
  );

  const headerBadgeCls =
    activeMs.status === 'Completed'
      ? 'badge-green'
      : activeMs.status === 'Under inspection'
      ? 'badge-blue'
      : 'badge-amber';

  const header = el('header', { className: 'page-header' }, [
    el('div', null, [
      el('div', { className: 'row-wrap' }, [
        el('span', { className: `badge ${headerBadgeCls}`, text: activeMs.status }),
        el('span', { className: 'muted', text: `${activeMs.fileType} · Last inspected: ${String(activeMs.lastInspected).slice(0, 16)}` }),
      ]),
      el('h1', { className: 'page-title mt-1', text: activeMs.title }),
      el('p', {
        className: 'page-subtitle',
        text: `${activeMs.authors.join(', ') || activeMs.citekey} · ${activeMs.year} · ${activeMs.venue}`,
      }),
    ]),
    el('div', { className: 'page-actions' }, [
      manuscripts.length > 1 ? msSelector : null,
      el('button', {
        type: 'button',
        className: 'btn btn-sm',
        text: 'Export report',
        events: { click: () => ctx.navigate('reports') },
      }),
      el('button', {
        type: 'button',
        className: 'btn btn-sm',
        text: 'Integrity Chain',
        events: { click: () => ctx.navigate('chain') },
      }),
    ]),
  ]);

  container.appendChild(header);

  // Build Document Sections for Left Navigation & Center Manuscript Sheet
  const sections = [
    { id: 'sec-meta', label: '01 · Overview & Metadata', count: 0 },
    { id: 'sec-citations', label: '02 · Citation Lineage', count: alerts.length },
    { id: 'sec-excerpts', label: '03 · Verified Excerpts', count: contradictions.length },
    { id: 'sec-integrity', label: '04 · Inspection Summary', count: msFindings.length },
  ];

  // 1. Left Column: Collapsible Document Navigation
  const leftOpen = state.investigationNavOpen !== false;
  const leftNav = el(
    'aside',
    {
      className: 'doc-nav-panel',
      hidden: !leftOpen,
      inert: !leftOpen,
      'aria-label': 'Manuscript sections',
    },
    [
      el('div', { className: 'row-between' }, [
        el('strong', { text: 'Sections' }),
        el('span', { className: 'mono muted', text: activeMs.citekey }),
      ]),
      el(
        'div',
        { className: 'mt-2' },
        sections.map((sec, idx) =>
          el(
            'button',
            {
              type: 'button',
              className: idx === 0 ? 'doc-page-thumb is-active' : 'doc-page-thumb',
              events: {
                click: () => {
                  const target = container.querySelector(`#${sec.id}`);
                  if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
                },
              },
            },
            [
              el('span', { text: sec.label }),
              sec.count > 0 ? el('span', { className: 'badge badge-amber', text: String(sec.count) }) : null,
            ]
          )
        )
      ),
      el('div', { className: 'muted mt-2' }, [
        el('div', { text: `Archive note: ${activeMs.markdownPath || 'indexed'}` }),
      ]),
    ]
  );

  // 2. Center Column: White Manuscript Sheet with Zoom Controls & Highlighted Passages
  const zoomPct = state.viewerZoomPct || 100;
  const scaleFactor = (zoomPct / 100).toFixed(2);

  const passageBlocks = [];

  // Section 1: Metadata & Provenance
  passageBlocks.push(
    el('div', { id: 'sec-meta', className: 'manuscript-passage' }, [
      el('div', { className: 'muted mono', text: `RECORD METADATA · ${activeMs.citekey}` }),
      el('h2', { className: 'manuscript-title', text: activeMs.title }),
      el('div', { className: 'row-wrap mt-1' }, [
        activeMs.doi ? safeLink(`https://doi.org/${encodeURI(activeMs.doi)}`, `DOI: ${activeMs.doi}`) : el('span', { className: 'muted', text: 'No DOI recorded' }),
        activeMs.arxivId ? safeLink(`https://arxiv.org/abs/${encodeURIComponent(activeMs.arxivId)}`, `arXiv:${activeMs.arxivId}`) : null,
      ]),
    ])
  );

  // Section 2: Retracted Citations (if any)
  if (alerts.length) {
    for (const al of alerts) {
      const fKey = `retraction:${al.citekey}:${al.cited_doi || al.cited_title}`;
      const isSelected = activeFinding && activeFinding.key === fKey;
      passageBlocks.push(
        el(
          'div',
          {
            id: 'sec-citations',
            className: isSelected ? 'manuscript-passage is-retracted-link' : 'manuscript-passage',
          },
          [
            el('div', { className: 'row-between' }, [
              el('span', { className: 'badge badge-red', text: 'Retracted reference link' }),
              el('span', { className: 'mono muted', text: al.retraction_source || 'Registry notice' }),
            ]),
            el('p', {
              className: 'mt-1',
              text: `This manuscript cites “${al.cited_title || al.cited_doi}”, which carries an active retraction notice (${al.retraction_reason || 'registry match'}).`,
            }),
            el('button', {
              type: 'button',
              className: 'btn btn-sm',
              text: 'Inspect in Evidence Panel',
              events: {
                click: () => store.setState({ selectedFindingKey: fKey, investigationTab: 'evidence' }, 'investigations'),
              },
            }),
          ]
        )
      );
    }
  } else {
    passageBlocks.push(
      el('div', { id: 'sec-citations', className: 'manuscript-passage' }, [
        el('span', { className: 'badge badge-green', text: 'Citation status' }),
        el('p', { className: 'mt-1', text: 'No retracted references were detected in the verified citation list for this manuscript.' }),
      ])
    );
  }

  // Section 3: Verified Verbatim Excerpts & Conflicting Claims
  if (contradictions.length) {
    contradictions.forEach((c, i) => {
      const isNew = c.new_citekey === activeMs.citekey;
      const quoteText = isNew ? c.new_quote : c.existing_quote;
      const claimText = isNew ? c.new_claim : c.existing_claim;
      const pageNum = isNew ? c.new_page : c.existing_page;
      const fKey = `contradiction:${c.relation_id}`;
      const isSelected = activeFinding && activeFinding.key === fKey;

      passageBlocks.push(
        el(
          'div',
          {
            id: i === 0 ? 'sec-excerpts' : undefined,
            className: isSelected ? 'manuscript-passage is-info-link' : 'manuscript-passage is-highlighted',
          },
          [
            el('div', { className: 'row-between' }, [
              el('span', { className: 'badge badge-blue', text: `Verified excerpt · p. ${pageNum || '?'}` }),
              el('span', { className: 'muted', text: `Conflicts with ${isNew ? c.existing_citekey : c.new_citekey}` }),
            ]),
            el('blockquote', { className: 'manuscript-quote mt-1', text: `“${quoteText || claimText || ''}”` }),
            el('p', { className: 'muted', text: claimText || '' }),
          ]
        )
      );
    });
  } else {
    passageBlocks.push(
      el('div', { id: 'sec-excerpts', className: 'manuscript-passage' }, [
        el('div', { className: 'muted mono', text: 'VERIFIED EXCERPTS' }),
        el('p', {
          className: 'mt-1',
          text: 'Verified claims for this manuscript are indexed in your Living Vault archive with no unresolved quantitative contradictions.',
        }),
      ])
    );
  }

  // Section 4: Inspection Summary
  passageBlocks.push(
    el('div', { id: 'sec-integrity', className: 'manuscript-passage' }, [
      el('div', { className: 'muted mono', text: 'INSPECTION OVERVIEW' }),
      el('p', {
        className: 'mt-1',
        text: `Findings recorded: ${msFindings.length} (${alerts.length} retracted link, ${contradictions.length} contradicting claim${contradictions.length === 1 ? '' : 's'}). Review decisions preserve both original findings and researcher annotations.`,
      }),
    ])
  );

  const manuscriptSheet = el(
    'article',
    {
      className: 'manuscript-sheet',
      cssVars: { '--viewer-scale': scaleFactor },
    },
    passageBlocks
  );

  const centerViewer = el('section', { className: 'manuscript-viewer-panel', 'aria-label': 'Manuscript viewer' }, [
    el('div', { className: 'viewer-toolbar' }, [
      el('div', { className: 'row-wrap' }, [
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-sm',
            'aria-pressed': leftOpen ? 'true' : 'false',
            events: { click: () => store.setState({ investigationNavOpen: !leftOpen }, 'investigations') },
          },
          [icon('panel-left', 13), el('span', { text: leftOpen ? 'Hide sections' : 'Show sections' })]
        ),
      ]),
      el('div', { className: 'row-wrap' }, [
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-sm',
            'aria-label': 'Zoom out',
            events: {
              click: () => store.setState({ viewerZoomPct: Math.max(85, zoomPct - 10) }, 'investigations'),
            },
          },
          [icon('zoom-out', 13)]
        ),
        el('span', { className: 'mono muted', text: `${zoomPct}%` }),
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-sm',
            'aria-label': 'Zoom in',
            events: {
              click: () => store.setState({ viewerZoomPct: Math.min(125, zoomPct + 10) }, 'investigations'),
            },
          },
          [icon('zoom-in', 13)]
        ),
        el('button', {
          type: 'button',
          className: 'btn btn-sm',
          text: 'Fit width',
          events: { click: () => store.setState({ viewerZoomPct: 100 }, 'investigations') },
        }),
      ]),
    ]),
    manuscriptSheet,
  ]);

  // 3. Right Column: Contextual Investigation Panel (Findings | Evidence | Relationships | History)
  const rightTab = state.investigationTab || 'findings';
  const panelTabs = [
    { id: 'findings', label: `Findings (${msFindings.length})` },
    { id: 'evidence', label: 'Evidence' },
    { id: 'relationships', label: 'Relationships' },
    { id: 'history', label: 'History' },
  ];

  let rightBody;
  if (rightTab === 'findings') {
    rightBody = msFindings.length
      ? el(
          'div',
          { className: 'stack-sm mt-2' },
          msFindings.map((f) => {
            const isSel = activeFinding && activeFinding.key === f.key;
            return el(
              'button',
              {
                type: 'button',
                className: `finding-row-btn sev-${f.severity}`,
                dataset: { selected: isSel ? 'true' : 'false' },
                events: {
                  click: () => store.setState({ selectedFindingKey: f.key }, 'investigations'),
                },
              },
              [
                el('div', { className: 'row-between' }, [
                  el('span', { className: `badge badge-${f.severity}`, text: f.category }),
                  el('span', { className: 'muted', text: f.reviewStatus }),
                ]),
                el('strong', { text: f.title }),
                el('div', { className: 'muted', text: f.summary }),
              ]
            );
          })
        )
      : el('div', { className: 'muted mt-2', text: 'No unresolved findings for this manuscript.' });
  } else if (rightTab === 'evidence') {
    rightBody = el('div', { className: 'stack-md mt-2' }, [
      activeFinding
        ? el('div', { className: 'surface-card-muted stack-sm' }, [
            el('span', { className: `badge badge-${activeFinding.severity}`, text: activeFinding.category }),
            el('strong', { text: activeFinding.title }),
            el('p', { className: 'muted', text: activeFinding.summary }),
            el('div', { className: 'row-wrap' }, [
              el('button', {
                type: 'button',
                className: 'btn btn-sm',
                text: 'Open in Evidence Atlas',
                events: { click: () => ctx.navigate('atlas') },
              }),
              el('button', {
                type: 'button',
                className: 'btn btn-sm',
                text: 'Trace Impact',
                events: {
                  click: () => {
                    store.setState({ selectedChainFindingKey: activeFinding.key }, 'chain');
                    ctx.navigate('chain');
                  },
                },
              }),
            ]),
          ])
        : el('div', { className: 'muted', text: 'Select a finding to inspect its underlying evidence.' }),
    ]);
  } else if (rightTab === 'relationships') {
    rightBody = el('div', { className: 'stack-sm mt-2' }, [
      el('div', { className: 'muted', text: `Connected records for ${activeMs.citekey}:` }),
      ...alerts.map((al) =>
        el('div', { className: 'surface-card-muted' }, [
          el('span', { className: 'badge badge-red', text: 'Retracted citation' }),
          el('div', { className: 'mt-1', text: al.cited_title || al.cited_doi }),
        ])
      ),
      ...contradictions.map((c) =>
        el('div', { className: 'surface-card-muted' }, [
          el('span', { className: 'badge badge-blue', text: 'Claim divergence' }),
          el('div', { className: 'mt-1', text: `${c.new_citekey} ↔ ${c.existing_citekey}` }),
        ])
      ),
      alerts.length + contradictions.length === 0
        ? el('div', { className: 'muted', text: 'No cross-manuscript conflicts recorded.' })
        : null,
    ]);
  } else {
    const recentEvents = [...(state.auditEvents || [])]
      .filter((ev) => !ev.artifact_id || String(ev.summary || '').includes(activeMs.citekey) || ev.event_type === 'RUN_COMPLETED')
      .slice(-8)
      .reverse();
    rightBody = el(
      'div',
      { className: 'stack-sm mt-2' },
      recentEvents.length
        ? recentEvents.map((ev) =>
            el('div', { className: 'list-row' }, [
              el('div', null, [
                el('strong', { text: humanEventName(ev.event_type) }),
                el('div', { className: 'muted', text: ev.summary || '' }),
              ]),
              el('span', { className: 'mono muted', text: `#${ev.seq}` }),
            ])
          )
        : [el('div', { className: 'muted', text: 'No manuscript history entries recorded yet.' })]
    );
  }

  const rightPanel = el('aside', { className: 'investigation-panel', 'aria-label': 'Investigation details' }, [
    el(
      'div',
      { className: 'pill-row', role: 'tablist' },
      panelTabs.map((t) =>
        el('button', {
          type: 'button',
          role: 'tab',
          'aria-selected': rightTab === t.id ? 'true' : 'false',
          className: rightTab === t.id ? 'filter-pill is-active' : 'filter-pill',
          text: t.label,
          events: { click: () => store.setState({ investigationTab: t.id }, 'investigations') },
        })
      )
    ),
    rightBody,
  ]);

  const shell = el(
    'div',
    {
      className: leftOpen ? 'investigation-shell' : 'investigation-shell is-left-collapsed',
    },
    [leftNav, centerViewer, rightPanel]
  );

  container.appendChild(shell);

  // Restore scroll position inside the manuscript viewer
  if (prevScrollTop > 0) {
    const newViewer = container.querySelector('.manuscript-sheet');
    if (newViewer) newViewer.scrollTop = prevScrollTop;
  }
}
