/**
 * LitSentinel Page 09: Report & Export (`frontend/js/pages/reports.js`)
 *
 * Exposes strictly the verified backend export formats (Markdown, BibTeX, ICS),
 * preserving the distinction between findings, evidence, and human decisions.
 */

import { el, clearNode, icon, safeLink } from '../dom.js';
import { store } from '../store.js';
import { deriveFindings, deriveManuscripts } from '../model.js';

export function renderReportsPage(container, ctx) {
  clearNode(container);
  const state = store.getState();
  const format = state.reportFormat || 'markdown';
  const manuscripts = deriveManuscripts(state);
  const findings = deriveFindings(state);
  const approvals = state.approvalsList || [];
  const ov = state.vaultOverview || {};
  const digest = state.latestDigest;
  const deadlines = ov.deadlines || [];

  const header = el('header', { className: 'page-header' }, [
    el('div', null, [
      el('h1', { className: 'page-title', text: 'Report & Export' }),
      el('p', {
        className: 'page-subtitle',
        text: 'Review investigation contents and download a structured research-integrity record.',
      }),
    ]),
  ]);
  container.appendChild(header);

  const exportFormats = [
    { id: 'markdown', label: 'Markdown Report (.md)', href: '/api/v1/vault/export/digest', filename: 'morning_digest.md' },
    { id: 'bibtex', label: 'Escaped BibTeX (.bib)', href: '/api/v1/vault/export/bibtex', filename: 'references.bib' },
    { id: 'ics', label: 'Deadlines Calendar (.ics)', href: '/api/v1/vault/export/ics', filename: 'deadlines.ics' },
  ];

  const activeFormat = exportFormats.find((f) => f.id === format) || exportFormats[0];

  // Included Sections Summary
  const summaryCard = el('section', { className: 'surface-card' }, [
    el('div', { className: 'section-header' }, [
      el('div', null, [
        el('h2', { className: 'section-title', text: 'Included investigation records' }),
        el('p', {
          className: 'section-caption',
          text: 'Preserves factual findings, verified evidence, and human decisions separately without implying unverified scientific truth.',
        }),
      ]),
      el(
        'div',
        { className: 'pill-row', role: 'tablist', 'aria-label': 'Supported export formats' },
        exportFormats.map((f) =>
          el('button', {
            type: 'button',
            role: 'tab',
            'aria-selected': activeFormat.id === f.id ? 'true' : 'false',
            className: activeFormat.id === f.id ? 'filter-pill is-active' : 'filter-pill',
            text: f.label,
            events: { click: () => store.setState({ reportFormat: f.id }, 'reports') },
          })
        )
      ),
    ]),

    el('div', { className: 'impact-summary-grid' }, [
      el('div', { className: 'metric-tile' }, [
        el('div', { className: 'metric-value', text: String(manuscripts.length) }),
        el('div', { className: 'metric-label', text: 'Manuscripts & sources' }),
      ]),
      el('div', { className: 'metric-tile' }, [
        el('div', { className: 'metric-value', text: String(findings.length) }),
        el('div', { className: 'metric-label', text: 'Findings & alerts' }),
      ]),
      el('div', { className: 'metric-tile' }, [
        el('div', { className: 'metric-value', text: String(approvals.length) }),
        el('div', { className: 'metric-label', text: 'Human decisions' }),
      ]),
      el('div', { className: 'metric-tile' }, [
        el('div', { className: 'metric-value', text: String(deadlines.length) }),
        el('div', { className: 'metric-label', text: 'Calendar dates' }),
      ]),
    ]),

    el('div', { className: 'row-wrap mt-3' }, [
      el(
        'a',
        {
          href: activeFormat.href,
          download: activeFormat.filename,
          className: 'btn btn-primary',
        },
        [icon('download', 14), el('span', { text: `Download ${activeFormat.filename}` })]
      ),
      activeFormat.id === 'bibtex'
        ? el(
            'button',
            {
              type: 'button',
              className: 'btn',
              events: {
                click: async () => {
                  try {
                    await navigator.clipboard.writeText(ov.bibtex || '');
                    ctx.showToast('Copied references.bib to clipboard');
                  } catch (_err) {
                    ctx.showToast('Clipboard unavailable in this browser context');
                  }
                },
              },
            },
            [icon('copy', 14), el('span', { text: 'Copy BibTeX' })]
          )
        : null,
    ]),
  ]);

  container.appendChild(summaryCard);

  // Format-Specific Live Preview
  if (activeFormat.id === 'markdown') {
    const sections = digest && Array.isArray(digest.sections) ? digest.sections : [];
    container.appendChild(
      el('section', { className: 'surface-card' }, [
        el('div', { className: 'section-header' }, [
          el('h2', { className: 'section-title', text: 'Markdown inspection summary preview' }),
          el('span', { className: 'muted', text: digest?.generated_at || 'Awaiting completed inspection' }),
        ]),
        sections.length
          ? el(
              'div',
              { className: 'stack-md' },
              sections.map((sec) =>
                el('div', { className: 'surface-card-muted' }, [
                  el('strong', { text: sec.heading || sec.title || 'Section' }),
                  Array.isArray(sec.items) && sec.items.length
                    ? el('ul', null, sec.items.map((item) => el('li', { text: typeof item === 'string' ? item : JSON.stringify(item) })))
                    : el('div', { className: 'muted mt-1', text: sec.body || 'No entries in section.' }),
                ])
              )
            )
          : el('div', { className: 'muted', text: 'Complete an inspection to populate the structured Markdown report.' }),
      ])
    );
  } else if (activeFormat.id === 'bibtex') {
    const pre = el('pre', { className: 'code-viewer-pre' });
    const lines = String(ov.bibtex || '% references.bib is empty. Complete an inspection to generate escaped BibTeX entries.').split('\n');
    lines.forEach((line, idx) => {
      if (idx > 0) pre.appendChild(document.createTextNode('\n'));
      const trimmed = line.trim();
      if (trimmed.startsWith('%')) pre.appendChild(el('span', { className: 'bib-comment-warn', text: line }));
      else if (/^@[a-zA-Z]+\s*\{/.test(trimmed)) {
        const b = line.indexOf('{');
        pre.appendChild(el('span', { className: 'bib-entry-type', text: line.slice(0, b + 1) }));
        pre.appendChild(el('span', { className: 'bib-citekey', text: line.slice(b + 1) }));
      } else if (line.includes('=')) {
        const eq = line.indexOf('=');
        pre.appendChild(el('span', { className: 'bib-field-key', text: line.slice(0, eq + 1) }));
        pre.appendChild(el('span', { text: line.slice(eq + 1) }));
      } else {
        pre.appendChild(document.createTextNode(line));
      }
    });
    container.appendChild(
      el('section', { className: 'surface-card' }, [
        el('div', { className: 'section-header' }, [
          el('h2', { className: 'section-title', text: 'Deterministic LaTeX-escaped references.bib' }),
        ]),
        pre,
      ])
    );
  } else {
    container.appendChild(
      el('section', { className: 'surface-card' }, [
        el('div', { className: 'section-header' }, [
          el('h2', { className: 'section-title', text: `Calendar dates & conflict check (${deadlines.length})` }),
        ]),
        deadlines.length
          ? el(
              'div',
              { className: 'stack-sm' },
              deadlines.map((dl) =>
                el('div', { className: 'list-row' }, [
                  el('div', null, [
                    el('strong', { text: `${dl.event_name} — ${dl.deadline_iso}` }),
                    el('div', { className: 'muted', text: dl.verbatim_quote || dl.source_artifact_id }),
                    dl.submission_url ? safeLink(dl.submission_url, dl.submission_url) : null,
                  ]),
                  el('span', {
                    className: dl.status === 'CONFLICT_NEEDS_REVIEW' ? 'badge badge-amber' : 'badge badge-green',
                    text: dl.status,
                  }),
                ])
              )
            )
          : el('div', { className: 'muted', text: 'No submission deadlines indexed yet.' }),
      ])
    );
  }
}
