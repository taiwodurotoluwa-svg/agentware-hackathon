/**
 * LitSentinel Page 06: Evidence Atlas (`frontend/js/pages/atlas.js`)
 *
 * Explores citations, external sources, and supporting evidence via:
 * - Searchable Source List (status, retraction flag, claim count)
 * - Clean fine-line SVG Relationship View
 * - Nuanced Source Details Panel (never automatically marking downstream claims false)
 */

import { el, clearNode, safeLink, svgEl } from '../dom.js';
import { store } from '../store.js';
import { deriveAtlasSources } from '../model.js';

export function renderAtlasPage(container, ctx) {
  clearNode(container);
  const state = store.getState();
  const sources = deriveAtlasSources(state);
  const ov = state.vaultOverview || {};
  const q = String(state.atlasSearch || '').trim().toLowerCase();

  const header = el('header', { className: 'page-header' }, [
    el('div', null, [
      el('h1', { className: 'page-title', text: 'Evidence Atlas' }),
      el('p', {
        className: 'page-subtitle',
        text: 'Explore the sources and evidence behind your manuscript.',
      }),
    ]),
    el('div', { className: 'page-actions' }, [
      el('input', {
        type: 'search',
        id: 'atlasSearchInput',
        name: 'atlas_search',
        className: 'field-input',
        placeholder: 'Filter sources by title, author, or DOI...',
        'aria-label': 'Filter sources in Evidence Atlas',
        value: state.atlasSearch || '',
        events: { input: (e) => store.setState({ atlasSearch: e.target.value }, 'atlas') },
      }),
    ]),
  ]);

  container.appendChild(header);

  if (!sources.length) {
    container.appendChild(
      el('div', { className: 'empty-state-box' }, [
        el('h2', { className: 'empty-state-title', text: 'No sources indexed in the Evidence Atlas yet' }),
        el('p', {
          className: 'empty-state-desc',
          text: 'Run an inspection to resolve citations, identify any retracted ancestors, and map relationships between manuscript claims and external records.',
        }),
        el('button', {
          type: 'button',
          className: 'btn btn-primary mt-2',
          text: 'Open Upload & Inspection Setup',
          events: { click: () => ctx.navigate('upload') },
        }),
      ])
    );
    return;
  }

  const filtered = sources.filter((s) => {
    if (!q) return true;
    return `${s.title} ${s.author} ${s.doi} ${s.verificationStatus}`.toLowerCase().includes(q);
  });

  const activeSource =
    filtered.find((s) => s.id === state.selectedAtlasSourceId) || filtered[0] || sources[0];

  // Left: Searchable Source List
  const sourceListCard = el('section', { className: 'surface-card' }, [
    el('div', { className: 'section-header' }, [
      el('h2', { className: 'section-title', text: `Sources (${filtered.length})` }),
    ]),
    el(
      'div',
      { className: 'stack-sm' },
      filtered.length
        ? filtered.map((src) => {
            const isSel = activeSource && src.id === activeSource.id;
            const isRet = src.retractionStatus === 'RETRACTED';
            return el(
              'button',
              {
                type: 'button',
                className: `finding-row-btn ${isRet ? 'sev-red' : 'sev-green'}`,
                'aria-pressed': isSel ? 'true' : 'false',
                events: { click: () => store.setState({ selectedAtlasSourceId: src.id }, 'atlas') },
              },
              [
                el('div', { className: 'row-between' }, [
                  el('span', { className: isRet ? 'badge badge-red' : 'badge badge-green', text: isRet ? 'Retracted' : src.year }),
                  el('span', { className: 'muted', text: `${src.claimsCount} claim${src.claimsCount === 1 ? '' : 's'}` }),
                ]),
                el('strong', { text: src.title }),
                el('div', { className: 'muted', text: `${src.author} · ${src.verificationStatus}` }),
              ]
            );
          })
        : [el('div', { className: 'muted', text: 'No sources match your search.' })]
    ),
  ]);

  // Right Top: Clean Fine-Line Evidence Relationship Diagram SVG
  const graphSvg = buildAtlasRelationshipSvg(activeSource, ov);
  const graphCard = el('section', { className: 'atlas-graph-box' }, [
    el('div', { className: 'section-header' }, [
      el('div', null, [
        el('h2', { className: 'section-title', text: 'Evidence relationship view' }),
        el('p', {
          className: 'section-caption',
          text: 'Focused on the selected source so citation dependencies stay clear and readable.',
        }),
      ]),
    ]),
    graphSvg,
  ]);

  // Right Bottom: Source Details Panel (preserves researcher judgment on retracted sources)
  const isRetracted = activeSource.retractionStatus === 'RETRACTED';
  const relatedContras = (ov.contradictions || []).filter((c) =>
    activeSource.relatedManuscripts.includes(c.new_citekey) ||
    activeSource.relatedManuscripts.includes(c.existing_citekey)
  );

  const detailsCard = el('section', { className: 'surface-card' }, [
    el('div', { className: 'section-header' }, [
      el('div', null, [
        el('h2', { className: 'section-title', text: activeSource.title }),
        el('p', { className: 'section-caption', text: `${activeSource.author} · ${activeSource.year}` }),
      ]),
      el('span', {
        className: isRetracted ? 'badge badge-red' : 'badge badge-green',
        text: activeSource.verificationStatus,
      }),
    ]),
    el('div', { className: 'stack-sm' }, [
      el('div', { className: 'row-wrap' }, [
        activeSource.doi
          ? safeLink(`https://doi.org/${encodeURI(activeSource.doi)}`, `DOI: ${activeSource.doi}`)
          : el('span', { className: 'muted', text: 'No printed DOI' }),
        activeSource.arxivId
          ? safeLink(`https://arxiv.org/abs/${encodeURIComponent(activeSource.arxivId)}`, `arXiv:${activeSource.arxivId}`)
          : null,
      ]),
      el('p', { className: 'muted', text: activeSource.note }),
      isRetracted
        ? el('div', { className: 'surface-card-muted' }, [
            el('strong', { text: 'Retraction notice recorded' }),
            el('p', {
              className: 'muted mt-1',
              text: 'A retraction notice means connected claims warrant careful re-evaluation — it does not automatically prove every downstream statement in citing manuscripts is false.',
            }),
          ])
        : null,
      el('div', { className: 'row-between mt-1' }, [
        el('span', {
          className: 'muted',
          text: `Connected manuscripts: ${activeSource.relatedManuscripts.join(', ') || 'None'} · Divergent claims: ${relatedContras.length}`,
        }),
        activeSource.relatedManuscripts[0]
          ? el('button', {
              type: 'button',
              className: 'btn btn-sm',
              text: 'Open in Investigation →',
              events: {
                click: () => {
                  store.setState({ selectedPaperCitekey: activeSource.relatedManuscripts[0] }, 'investigations');
                  ctx.navigate('investigations');
                },
              },
            })
          : null,
      ]),
    ]),
  ]);

  container.appendChild(
    el('div', { className: 'atlas-grid' }, [
      sourceListCard,
      el('div', { className: 'stack-md' }, [graphCard, detailsCard]),
    ])
  );
}

function buildAtlasRelationshipSvg(activeSource, ov) {
  const s = (tag, attrs, children = []) => svgEl(tag, attrs, children);
  const txt = (str, attrs, maxLen = 23) => {
    const raw = String(str || '');
    const t = s('text', attrs);
    t.textContent = raw.length > maxLen ? `${raw.slice(0, maxLen - 1)}…` : raw;
    return t;
  };

  const isRet = activeSource.retractionStatus === 'RETRACTED';
  const strokeColor = isRet ? '#B91C1C' : '#15803D';
  const linkedPapers = activeSource.relatedManuscripts || [];
  const primaryPaperTitle =
    ((ov.papers || []).find((p) => p.citekey === linkedPapers[0])?.title) ||
    linkedPapers[0] ||
    'Manuscript claim';
  const hasContra = (ov.contradictions || []).length > 0;

  return s(
    'svg',
    {
      viewBox: '0 0 640 210',
      class: 'atlas-graph-svg',
      role: 'img',
      'aria-label': `Evidence relationship diagram for ${activeSource.title}`,
    },
    [
      // Left node: Selected Source
      s('rect', {
        x: '20',
        y: '58',
        width: '180',
        height: '84',
        rx: '6',
        fill: '#FFFFFF',
        stroke: strokeColor,
        'stroke-width': '1.5',
      }),
      txt(isRet ? 'RETRACTED SOURCE' : 'VERIFIED SOURCE', {
        x: '32',
        y: '80',
        fill: strokeColor,
        'font-size': '9.5',
        'font-weight': '700',
      }),
      txt(activeSource.title, {
        x: '32',
        y: '102',
        fill: '#0F1115',
        'font-size': '11.5',
        'font-weight': '600',
      }),
      txt(activeSource.author, {
        x: '32',
        y: '122',
        fill: '#64748B',
        'font-size': '10',
      }),

      // Center connector lines
      s('line', {
        x1: '200',
        y1: '100',
        x2: '258',
        y2: '70',
        stroke: strokeColor,
        'stroke-width': '1.5',
        'stroke-dasharray': isRet ? '5 4' : 'none',
        class: 'lineage-edge',
      }),
      s('line', {
        x1: '200',
        y1: '100',
        x2: '258',
        y2: '140',
        stroke: hasContra ? '#1D4ED8' : '#CBD5E1',
        'stroke-width': '1.5',
        class: 'lineage-edge',
      }),

      // Right-Top: Connected Manuscript
      s('rect', {
        x: '258',
        y: '28',
        width: '185',
        height: '72',
        rx: '6',
        fill: '#FFFFFF',
        stroke: '#CBD5E1',
        'stroke-width': '1.2',
      }),
      txt('MANUSCRIPT CITING SOURCE', { x: '270', y: '48', fill: '#64748B', 'font-size': '9', 'font-weight': '700' }),
      txt(primaryPaperTitle, { x: '270', y: '68', fill: '#0F1115', 'font-size': '11.5', 'font-weight': '600' }),
      txt(linkedPapers[0] || 'Indexed paper', { x: '270', y: '86', fill: '#475569', 'font-size': '10' }),

      // Right-Bottom: Claims / Findings
      s('rect', {
        x: '258',
        y: '112',
        width: '185',
        height: '72',
        rx: '6',
        fill: '#FFFFFF',
        stroke: hasContra ? '#1D4ED8' : '#CBD5E1',
        'stroke-width': '1.2',
      }),
      txt('EVIDENCE & CLAIMS', { x: '270', y: '132', fill: hasContra ? '#1D4ED8' : '#64748B', 'font-size': '9', 'font-weight': '700' }),
      txt(`${activeSource.claimsCount} related claim link(s)`, { x: '270', y: '152', fill: '#0F1115', 'font-size': '11.5', 'font-weight': '600' }),
      txt(isRet ? 'Requires claim review' : 'Supported in archive', { x: '270', y: '170', fill: '#475569', 'font-size': '10' }),

      // Far-Right: Investigation Outcome Node
      s('line', { x1: '443', y1: '64', x2: '486', y2: '100', stroke: '#CBD5E1', 'stroke-width': '1.2' }),
      s('line', { x1: '443', y1: '148', x2: '486', y2: '100', stroke: '#CBD5E1', 'stroke-width': '1.2' }),
      s('rect', {
        x: '486',
        y: '68',
        width: '134',
        height: '64',
        rx: '6',
        fill: isRet ? '#FEF2F2' : '#F0FDF4',
        stroke: strokeColor,
        'stroke-width': '1.2',
      }),
      txt('STATUS', { x: '498', y: '90', fill: strokeColor, 'font-size': '9', 'font-weight': '700' }),
      txt(isRet ? 'Needs Review' : 'Consistent', { x: '498', y: '110', fill: '#0F1115', 'font-size': '11.5', 'font-weight': '700' }),
    ]
  );
}
