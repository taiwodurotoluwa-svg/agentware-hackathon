/**
 * LitSentinel Page 07: Integrity Chain (`frontend/js/pages/chain.js`)
 *
 * Traces how individual Findings connect across Passages, Claims, Sources,
 * Sections, and Decisions — preserving multi-state nuance instead of collapsing
 * a manuscript into a binary safe/unsafe badge.
 */

import { el, clearNode } from '../dom.js';
import { store } from '../store.js';
import { deriveFindings, deriveManuscripts } from '../model.js';

export function renderChainPage(container, ctx) {
  clearNode(container);
  const state = store.getState();
  const findings = deriveFindings(state);
  const manuscripts = deriveManuscripts(state);
  const ov = state.vaultOverview || {};
  const approvals = state.approvalsList || [];

  const header = el('header', { className: 'page-header' }, [
    el('div', null, [
      el('h1', { className: 'page-title', text: 'Integrity Chain' }),
      el('p', {
        className: 'page-subtitle',
        text: 'Understand how findings connect to claims, sources, and decisions.',
      }),
    ]),
  ]);
  container.appendChild(header);

  if (!findings.length && !manuscripts.length) {
    container.appendChild(
      el('div', { className: 'empty-state-box' }, [
        el('h2', { className: 'empty-state-title', text: 'No integrity chains recorded yet' }),
        el('p', {
          className: 'empty-state-desc',
          text: 'Inspect a manuscript to trace how citation findings, isolated text, claims, and human decisions depend on one another.',
        }),
        el('button', {
          type: 'button',
          className: 'btn btn-primary mt-2',
          text: 'Upload Manuscript',
          events: { click: () => ctx.navigate('upload') },
        }),
      ])
    );
    return;
  }

  // Multi-Dimensional Nuanced Integrity State Bar (Never naive Safe/Unsafe!)
  const verifiedCount = manuscripts.filter((m) => m.retractionStatus === 'CLEAN' && m.zombieCitationsCount === 0).length;
  const unresolvedCount = findings.filter((f) => !f.resolved).length;
  const decidedApproved = approvals.filter((a) => a.status === 'APPROVED').length;
  const divergentCount = (ov.contradictions || []).length;

  const summaryGrid = el('section', { className: 'impact-summary-grid', 'aria-label': 'Nuanced manuscript states' }, [
    el('div', { className: 'metric-tile' }, [
      el('div', { className: 'metric-value', text: String(verifiedCount) }),
      el('div', { className: 'metric-label', text: 'Verified sources' }),
      el('div', { className: 'metric-note', text: 'Confirmed metadata & citations' }),
    ]),
    el('div', { className: 'metric-tile' }, [
      el('div', { className: 'metric-value', text: String(unresolvedCount) }),
      el('div', { className: 'metric-label', text: 'Unresolved concerns' }),
      el('div', { className: 'metric-note', text: 'Open findings awaiting judgment' }),
    ]),
    el('div', { className: 'metric-tile' }, [
      el('div', { className: 'metric-value', text: String(decidedApproved) }),
      el('div', { className: 'metric-label', text: 'Reviewed decisions' }),
      el('div', { className: 'metric-note', text: 'Explicit operator dispositions' }),
    ]),
    el('div', { className: 'metric-tile' }, [
      el('div', { className: 'metric-value', text: String(divergentCount) }),
      el('div', { className: 'metric-label', text: 'Contradictions noted' }),
      el('div', { className: 'metric-note', text: 'Preserved side by side' }),
    ]),
  ]);
  container.appendChild(summaryGrid);

  if (!findings.length) {
    container.appendChild(
      el('div', { className: 'surface-card' }, [
        el('strong', { text: 'No open dependency chains triggered' }),
        el('p', {
          className: 'muted mt-1',
          text: `All ${manuscripts.length} indexed manuscript(s) currently show no upstream retraction or contradiction dependencies.`,
        }),
      ])
    );
    return;
  }

  const activeFinding =
    findings.find((f) => f.key === state.selectedChainFindingKey) || findings[0];

  // Left: Finding Selector
  const selectorCard = el('section', { className: 'surface-card' }, [
    el('div', { className: 'section-header' }, [
      el('h2', { className: 'section-title', text: 'Select a finding to trace' }),
    ]),
    el(
      'div',
      { className: 'stack-sm' },
      findings.map((f) => {
        const isSel = f.key === activeFinding.key;
        return el(
          'button',
          {
            type: 'button',
            className: `finding-row-btn sev-${f.severity}`,
            'aria-pressed': isSel ? 'true' : 'false',
            events: { click: () => store.setState({ selectedChainFindingKey: f.key }, 'chain') },
          },
          [
            el('div', { className: 'row-between' }, [
              el('span', { className: `badge badge-${f.severity}`, text: f.category }),
              el('span', { className: 'muted', text: f.reviewStatus }),
            ]),
            el('strong', { text: f.title }),
            el('div', { className: 'muted', text: f.manuscriptTitle }),
          ]
        );
      })
    ),
  ]);

  // Right: Impact & Relationship Chain Breakdown
  const matchingBlast =
    activeFinding.category === 'Retracted Citation'
      ? (ov.blast_radius || []).find((b) =>
          (activeFinding.raw?.cited_doi && b.retracted_doi === activeFinding.raw.cited_doi) ||
          (Array.isArray(b.affected_papers) && b.affected_papers.includes(activeFinding.manuscriptId))
        )
      : null;

  const affectedPapers = matchingBlast ? matchingBlast.affected_papers || [activeFinding.manuscriptId] : [activeFinding.manuscriptId];
  const affectedClaimsCount = matchingBlast ? matchingBlast.affected_claims_count || 1 : 1;

  const chainDetailCard = el('section', { className: 'surface-card stack-md' }, [
    el('div', { className: 'section-header' }, [
      el('div', null, [
        el('h2', { className: 'section-title', text: activeFinding.title }),
        el('p', { className: 'section-caption', text: activeFinding.summary }),
      ]),
      el('span', { className: `badge badge-${activeFinding.severity}`, text: activeFinding.riskLabel }),
    ]),

    // 4-step Causal Chain Visualization
    el('div', { className: 'stack-sm' }, [
      el('div', { className: 'surface-card-muted' }, [
        el('span', { className: 'badge', text: '1 · Source / Trigger' }),
        el('div', { className: 'mt-1', text: activeFinding.sourceRef || activeFinding.manuscriptTitle }),
      ]),
      el('div', { className: 'surface-card-muted' }, [
        el('span', { className: 'badge badge-blue', text: '2 · Affected Passage & Claims' }),
        el('div', {
          className: 'mt-1',
          text: `${affectedClaimsCount} indexed claim(s) across ${affectedPapers.join(', ')} (verified directly from extracted passages).`,
        }),
      ]),
      el('div', { className: 'surface-card-muted' }, [
        el('span', { className: 'badge badge-amber', text: '3 · Potential Section Dependencies (Inferred for review)' }),
        el('div', {
          className: 'mt-1',
          text: 'Citations or claims referencing this source should be reviewed in context before drawing downstream conclusions.',
        }),
      ]),
      el('div', { className: 'surface-card-muted' }, [
        el('span', { className: 'badge badge-green', text: '4 · Recorded Human Decisions' }),
        el('div', { className: 'mt-1', text: `Current review state: ${activeFinding.reviewStatus}` }),
      ]),
    ]),

    el('div', { className: 'row-wrap' }, [
      el('button', {
        type: 'button',
        className: 'btn btn-primary btn-sm',
        text: activeFinding.targetPage === 'quarantine' ? 'Review in Quarantine →' : 'Inspect Manuscript Passage →',
        events: {
          click: () => {
            if (activeFinding.targetPage === 'quarantine' && activeFinding.artifactId) {
              ctx.openQuarantineArtifact(activeFinding.artifactId);
            } else {
              store.setState({ selectedPaperCitekey: activeFinding.manuscriptId, selectedFindingKey: activeFinding.key }, 'investigations');
              ctx.navigate('investigations');
            }
          },
        },
      }),
    ]),
  ]);

  container.appendChild(el('div', { className: 'chain-grid' }, [selectorCard, chainDetailCard]));
}
