/**
 * LitSentinel Page 01: Mission Control (`frontend/js/pages/mission.js`)
 *
 * Answers at a glance:
 * - What manuscripts are currently being inspected?
 * - Which findings need attention?
 * - What has recently happened?
 * - What should the researcher do next?
 */

import { el, clearNode, icon } from '../dom.js';
import { store } from '../store.js';
import { deriveFindings, deriveManuscripts, humanEventName } from '../model.js';

/**
 * Render Page 01: Mission Control.
 * @param {HTMLElement} container
 * @param {object} ctx
 */
export function renderMissionPage(container, ctx) {
  clearNode(container);
  const state = store.getState();
  const manuscripts = deriveManuscripts(state);
  const findings = deriveFindings(state);
  const unresolvedFindings = findings.filter((f) => !f.resolved);
  const runs = state.runsList || [];
  const events = [...(state.auditEvents || [])].reverse().slice(0, 12);
  const ov = state.vaultOverview || {};

  // Page Header
  const header = el('header', { className: 'page-header' }, [
    el('div', null, [
      el('h1', { className: 'page-title', text: 'Mission Control' }),
      el('p', {
        className: 'page-subtitle',
        text: 'Inspect, understand, and verify the integrity of your research.',
      }),
    ]),
    el('div', { className: 'page-actions' }, [
      el(
        'button',
        {
          type: 'button',
          className: 'btn btn-primary',
          events: { click: () => ctx.navigate('upload') },
        },
        [icon('upload', 14), el('span', { text: 'Upload Manuscript' })]
      ),
      el(
        'button',
        {
          type: 'button',
          className: 'btn',
          events: {
            click: () => {
              const s = document.getElementById('globalSearchInput');
              if (s) s.focus();
            },
          },
        },
        [icon('search', 14), el('span', { text: 'Search' })]
      ),
      el(
        'button',
        {
          type: 'button',
          className: 'btn',
          events: { click: () => ctx.navigate('library') },
        },
        [el('span', { text: 'View recent investigations' })]
      ),
    ]),
  ]);

  container.appendChild(header);

  // Genuine Empty State (Zero fabricated statistics!)
  const hasAnySystemData = manuscripts.length > 0 || (state.quarantineList || []).length > 0 || runs.length > 0 || state.runStatus === 'RUNNING';
  if (!hasAnySystemData) {
    const emptyBox = el('section', { className: 'empty-state-box' }, [
      icon('file-text', 28),
      el('h2', { className: 'empty-state-title', text: 'Begin your first manuscript investigation' }),
      el('p', {
        className: 'empty-state-desc',
        text: 'Upload a research manuscript, email, or seminar note to reveal its second reading — checking citations for retractions, separating suspicious embedded instructions, and tracing claim relationships.',
      }),
      el('div', { className: 'row-wrap mt-2' }, [
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-primary',
            events: { click: () => ctx.navigate('upload') },
          },
          [icon('upload', 14), el('span', { text: 'Upload Manuscript' })]
        ),
        el(
          'button',
          {
            type: 'button',
            className: 'btn',
            events: { click: () => ctx.startPatrol() },
          },
          [icon('play', 14), el('span', { text: 'Run Sample Inspection' })]
        ),
      ]),
    ]);
    container.appendChild(emptyBox);
    return;
  }

  // Grounded Overview Metrics Row (Real counts only — zero fake percentages!)
  const underReviewCount = state.runStatus === 'RUNNING' ? Math.max(1, state.budget?.items_total || 1) : 0;
  const evidenceConnectionsCount = (ov.retraction_alerts || []).length + (ov.contradictions || []).length;
  const completedCount = runs.filter((r) => r.status === 'COMPLETED').length;

  const metricsRow = el('section', { className: 'metrics-row', 'aria-label': 'Investigation metrics' }, [
    el('div', { className: 'metric-tile' }, [
      el('div', { className: 'metric-value', text: String(underReviewCount || manuscripts.length) }),
      el('div', { className: 'metric-label', text: 'Manuscripts under review' }),
      el('div', {
        className: 'metric-note',
        text: underReviewCount > 0 ? `Stage: ${state.currentStage}` : `${manuscripts.length} indexed in library`,
      }),
    ]),
    el('div', { className: 'metric-tile' }, [
      el('div', { className: 'metric-value', text: String(unresolvedFindings.length) }),
      el('div', { className: 'metric-label', text: 'Findings requiring attention' }),
      el('div', { className: 'metric-note', text: `${findings.filter((f) => f.resolved).length} decisions recorded` }),
    ]),
    el('div', { className: 'metric-tile' }, [
      el('div', { className: 'metric-value', text: String(evidenceConnectionsCount) }),
      el('div', { className: 'metric-label', text: 'Evidence connections' }),
      el('div', { className: 'metric-note', text: 'Across verified claims & citations' }),
    ]),
    el('div', { className: 'metric-tile' }, [
      el('div', { className: 'metric-value', text: String(completedCount) }),
      el('div', { className: 'metric-label', text: 'Completed inspections' }),
      el('div', { className: 'metric-note', text: `${runs.length} total recorded run${runs.length === 1 ? '' : 's'}` }),
    ]),
  ]);

  // Left Column: Active Investigations + Recent Activity
  const activeInvestigationsCard = el('section', { className: 'surface-card' }, [
    el('div', { className: 'section-header' }, [
      el('div', null, [
        el('h2', { className: 'section-title', text: 'Active investigations' }),
        el('p', { className: 'section-caption', text: 'Select any manuscript title to open the full reading and investigation workspace.' }),
      ]),
      el('button', {
        type: 'button',
        className: 'btn btn-sm btn-subtle',
        text: 'Open Library →',
        events: { click: () => ctx.navigate('library') },
      }),
    ]),
    el(
      'div',
      { className: 'investigation-list' },
      manuscripts.length
        ? manuscripts.map((m) => {
            const statusCls =
              m.status === 'Under inspection'
                ? 'badge-blue'
                : m.status === 'Needs review'
                ? 'badge-amber'
                : 'badge-green';
            return el('article', { className: 'list-row' }, [
              el('div', { className: 'stack-sm' }, [
                el('button', {
                  type: 'button',
                  className: 'list-row-link',
                  text: m.title,
                  events: {
                    click: () => {
                      store.setState({ selectedPaperCitekey: m.citekey }, 'investigations');
                      ctx.navigate('investigations');
                    },
                  },
                }),
                el('div', {
                  className: 'muted',
                  text: `${m.fileType} · Added ${m.uploadDate} · ${m.findingsCount} finding${m.findingsCount === 1 ? '' : 's'} · Last activity: ${m.lastInspected}`,
                }),
              ]),
              el('span', { className: `badge ${statusCls}`, text: m.status }),
            ]);
          })
        : [
            el('div', { className: 'muted' }, [
              el('span', {
                text:
                  state.runStatus === 'RUNNING'
                    ? `Inspection ${state.runId || ''} in progress (${state.budget?.items_done || 0}/${state.budget?.items_total || 0} processed)…`
                    : 'No manuscript records indexed from this inspection yet.',
              }),
            ]),
          ]
    ),
  ]);

  const recentActivityCard = el('section', { className: 'surface-card' }, [
    el('div', { className: 'section-header' }, [
      el('div', null, [
        el('h2', { className: 'section-title', text: 'Recent activity' }),
        el('p', { className: 'section-caption', text: 'Chronological record of inspection milestones and decisions.' }),
      ]),
      el('button', {
        type: 'button',
        className: 'btn btn-sm btn-subtle',
        text: 'Audit Replay →',
        events: { click: () => ctx.navigate('replay') },
      }),
    ]),
    el(
      'div',
      { className: 'activity-list' },
      events.length
        ? events.map((ev) =>
            el('div', { className: 'list-row' }, [
              el('div', null, [
                el('div', { text: humanEventName(ev.event_type) }),
                el('div', { className: 'muted', text: ev.summary || ev.artifact_id || '' }),
              ]),
              el('span', { className: 'mono muted', text: `#${ev.seq}` }),
            ])
          )
        : [el('div', { className: 'muted', text: 'No recorded events yet.' })]
    ),
  ]);

  // Right Column: Findings Requiring Attention
  const findingsCard = el('section', { className: 'surface-card' }, [
    el('div', { className: 'section-header' }, [
      el('div', null, [
        el('h2', { className: 'section-title', text: 'Findings requiring attention' }),
        el('p', { className: 'section-caption', text: 'Select a finding to inspect its surrounding evidence.' }),
      ]),
      el('span', {
        className: unresolvedFindings.length > 0 ? 'badge badge-amber' : 'badge badge-green',
        text: `${unresolvedFindings.length} unresolved`,
      }),
    ]),
    el(
      'div',
      { className: 'finding-list' },
      unresolvedFindings.length
        ? unresolvedFindings.map((f) =>
            el(
              'button',
              {
                type: 'button',
                className: `finding-row-btn sev-${f.severity}`,
                events: {
                  click: () => {
                    if (f.targetPage === 'quarantine' && f.artifactId) {
                      ctx.openQuarantineArtifact(f.artifactId);
                    } else if (f.targetPage === 'investigations') {
                      store.setState(
                        {
                          selectedPaperCitekey: f.manuscriptId,
                          selectedFindingKey: f.key,
                          investigationTab: 'findings',
                        },
                        'investigations'
                      );
                      ctx.navigate('investigations');
                    } else {
                      ctx.navigate(f.targetPage || 'library');
                    }
                  },
                },
              },
              [
                el('div', { className: 'row-between' }, [
                  el('span', { className: `badge badge-${f.severity}`, text: `${f.category} · ${f.riskLabel}` }),
                  el('span', { className: 'muted', text: f.reviewStatus }),
                ]),
                el('strong', { text: f.title }),
                el('div', { className: 'muted', text: `${f.manuscriptTitle} — ${f.summary}` }),
              ]
            )
          )
        : [
            el('div', { className: 'muted' }, [
              el('span', { text: 'No unresolved findings require attention right now.' }),
            ]),
          ]
    ),
  ]);

  const splitGrid = el('div', { className: 'mission-split-grid' }, [
    el('div', { className: 'stack-md' }, [activeInvestigationsCard, recentActivityCard]),
    findingsCard,
  ]);

  container.appendChild(metricsRow);
  container.appendChild(splitGrid);
}
