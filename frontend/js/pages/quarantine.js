/**
 * LitSentinel Page 05: Quarantine & Approvals (`frontend/js/pages/quarantine.js`)
 *
 * Focused human review workspace:
 * - Filterable Findings Queue (`All`, `Unreviewed`, `Approved`, `Rejected`, `Quarantined`)
 * - Selected Finding: Original Content & Context (Split-Curtain Context Peeler `↔`), Detection Explanation,
 *   Content Classification (never assumes quoted text is a confirmed attack), and explicit Review Decision History.
 */

import { el, clearNode, setCssVar, icon, modalitySquircle } from '../dom.js';
import { store } from '../store.js';
import { api, ApiError } from '../api.js';
import { playSoundTick } from '../motion.js';

const approvalNoteDrafts = new Map();
let currentSplitPct = 50;

function inferContentNature(detail, payloads) {
  const kinds = (payloads || []).map((p) => String(p.kind || '').toLowerCase());
  const rawJoined = (payloads || []).map((p) => String(p.raw_text || '')).join(' ').toLowerCase();
  if (kinds.some((k) => k.includes('hidden') || k.includes('metadata') || k.includes('3_tr'))) {
    return 'Embedded invisible / hidden instruction — requires human verification against surrounding context.';
  }
  if (rawJoined.includes('quote') || rawJoined.includes('example') || rawJoined.includes('figure')) {
    return 'Possible quoted material or illustrative example — inspect context before treating as hostile.';
  }
  if ((detail.quarantine_reason || '').toLowerCase().includes('corrupt')) {
    return 'Malformed or unreadable file stream — isolated safely from parser.';
  }
  return 'Potentially suspicious instruction or external action request — held for operator review.';
}

export function renderQuarantinePage(container, ctx) {
  const activeEl = document.activeElement;
  const focusedApprovalId =
    activeEl && activeEl.dataset && activeEl.dataset.approvalNoteId ? activeEl.dataset.approvalNoteId : null;
  const focusedSelStart =
    focusedApprovalId && typeof activeEl.selectionStart === 'number' ? activeEl.selectionStart : null;

  clearNode(container);
  const state = store.getState();
  const qList = state.quarantineList || [];
  const approvals = state.approvalsList || [];
  const detail = state.quarantineDetail;
  const filter = state.quarantineFilter || 'all';

  const header = el('header', { className: 'page-header' }, [
    el('div', null, [
      el('h1', { className: 'page-title', text: 'Quarantine & Approvals' }),
      el('p', {
        className: 'page-subtitle',
        text: 'Review suspicious content and recorded decisions.',
      }),
    ]),
    el('div', { className: 'page-actions' }, [
      el('span', {
        className: approvals.filter((a) => a.status === 'PENDING').length > 0 ? 'badge badge-amber' : 'badge badge-green',
        text: `${approvals.filter((a) => a.status === 'PENDING').length} pending review`,
      }),
    ]),
  ]);

  container.appendChild(header);

  const filterTabs = [
    { id: 'all', label: 'All findings' },
    { id: 'unreviewed', label: 'Unreviewed' },
    { id: 'approved', label: 'Approved' },
    { id: 'rejected', label: 'Rejected' },
    { id: 'quarantined', label: 'Quarantined files' },
  ];

  const filterBar = el(
    'div',
    { className: 'pill-row', role: 'tablist', 'aria-label': 'Filter quarantine queue' },
    filterTabs.map((t) =>
      el('button', {
        type: 'button',
        role: 'tab',
        'aria-selected': filter === t.id ? 'true' : 'false',
        className: filter === t.id ? 'filter-pill is-active' : 'filter-pill',
        text: t.label,
        events: { click: () => store.setState({ quarantineFilter: t.id }, 'quarantine') },
      })
    )
  );
  container.appendChild(filterBar);

  if (!qList.length && !approvals.length) {
    container.appendChild(
      el('div', { className: 'empty-state-box' }, [
        el('h2', { className: 'empty-state-title', text: 'No suspicious content queued for review' }),
        el('p', {
          className: 'empty-state-desc',
          text: 'When a manuscript contains hidden instructions or requests an external action such as sending an email, the extracted content and proposed action pause here for review.',
        }),
        el('button', {
          type: 'button',
          className: 'btn btn-primary mt-2',
          text: 'Go to Upload & Inspection Setup',
          events: { click: () => ctx.navigate('upload') },
        }),
      ])
    );
    return;
  }

  // Filter queue items
  const filteredQ = qList.filter((item) => {
    const linked = approvals.find((a) => a.artifact_id === item.artifact_id);
    if (filter === 'quarantined') return item.status === 'QUARANTINED';
    if (filter === 'unreviewed') return !linked || linked.status === 'PENDING';
    if (filter === 'approved') return linked && linked.status === 'APPROVED';
    if (filter === 'rejected') return linked && linked.status === 'REJECTED';
    return true;
  });

  // Left: Findings Queue
  const queueCard = el('section', { className: 'surface-card' }, [
    el('div', { className: 'section-header' }, [
      el('div', null, [
        el('h2', { className: 'section-title', text: 'Findings queue' }),
        el('p', { className: 'section-caption', text: 'Select an item to inspect original content, context, and proposed actions.' }),
      ]),
      el('span', { className: 'badge', text: `${filteredQ.length}` }),
    ]),
    el(
      'div',
      { className: 'stack-sm' },
      filteredQ.length
        ? filteredQ.map((item) => {
            const isSel = item.artifact_id === state.selectedQuarantineId;
            const risk = Number(item.risk_score || 0);
            const sevCls = risk >= 0.7 ? 'badge-red' : 'badge-amber';
            const selectArtifact = async () => {
              store.setState({ selectedQuarantineId: item.artifact_id }, 'quarantine');
              try {
                const det = await api.getQuarantineDetail(item.artifact_id);
                if (det !== null) store.setState({ quarantineDetail: det }, 'quarantine');
              } catch (err) {
                ctx.showToast(`Could not load finding details: ${err.message}`);
              }
            };
            return el(
              'button',
              {
                type: 'button',
                className: `finding-row-btn ${risk >= 0.7 ? 'sev-red' : 'sev-amber'}`,
                'aria-pressed': isSel ? 'true' : 'false',
                events: { click: selectArtifact },
              },
              [
                el('div', { className: 'row-between' }, [
                  el('div', { className: 'row-wrap' }, [
                    modalitySquircle(item.modality),
                    el('strong', { text: item.source_uri || item.artifact_id }),
                  ]),
                  el('span', { className: `badge ${sevCls}`, text: `Risk ${risk.toFixed(2)}` }),
                ]),
                el('div', {
                  className: 'muted',
                  text: item.quarantine_reason || (item.tainted ? 'Flagged instruction separated from clean text' : 'Isolated'),
                }),
              ]
            );
          })
        : [el('div', { className: 'muted', text: 'No items match the current review filter.' })]
    ),
  ]);

  // Right: Selected Finding Details + Original Context Peeler
  const inspectorCard = buildSelectedFindingCard(detail, state.scannerMode);
  container.appendChild(el('div', { className: 'quarantine-grid' }, [queueCard, inspectorCard]));

  // Bottom: Review Actions & Decision History
  const filteredApprovals = approvals.filter((appr) => {
    if (filter === 'unreviewed') return appr.status === 'PENDING';
    if (filter === 'approved') return appr.status === 'APPROVED';
    if (filter === 'rejected') return appr.status === 'REJECTED';
    return true;
  });

  const approvalsSection = el('section', { className: 'surface-card' }, [
    el('div', { className: 'section-header' }, [
      el('div', null, [
        el('h2', { className: 'section-title', text: 'Human review & decision history' }),
        el('p', {
          className: 'section-caption',
          text: 'Approving authorizes only the specified safe-mode handling and never erases the underlying suspicious classification.',
        }),
      ]),
    ]),
    el(
      'div',
      { className: 'stack-md' },
      filteredApprovals.length
        ? filteredApprovals.map((appr) => buildDecisionRecordCard(appr, ctx.showToast))
        : [
            el('div', {
              className: 'muted',
              text: 'No action proposals match this filter. Autonomous external actions pause here whenever triggered.',
            }),
          ]
    ),
  ]);

  container.appendChild(approvalsSection);

  if (focusedApprovalId) {
    const restored = container.querySelector(`[data-approval-note-id="${CSS.escape(focusedApprovalId)}"]`);
    if (restored && !restored.disabled) {
      restored.focus();
      if (focusedSelStart !== null) {
        try {
          restored.setSelectionRange(focusedSelStart, focusedSelStart);
        } catch (_err) {
          // ignore
        }
      }
    }
  }
}

function buildSelectedFindingCard(detail, scannerMode) {
  if (!detail) {
    return el('section', { className: 'surface-card' }, [
      el('h2', { className: 'section-title', text: 'Selected finding context' }),
      el('p', {
        className: 'muted mt-1',
        text: 'Select a finding on the left to inspect its exact extracted text, surrounding manuscript excerpt, and detection rationale.',
      }),
    ]);
  }

  const payloads = Array.isArray(detail.stripped_payloads) ? detail.stripped_payloads : [];
  const rules = Array.isArray(detail.rules_triggered) ? detail.rules_triggered : [];
  const natureNote = inferContentNature(detail, payloads);
  const riskScore = Number(detail.risk_score || 0);

  const payloadNodes = payloads.length
    ? payloads.map((p, idx) =>
        el('div', { className: 'stripped-payload-box' }, [
          el('div', {
            className: 'mono',
            text: `Fragment #${idx + 1} · ${p.kind || 'text'} · Location: ${p.location || 'stream'}`,
          }),
          el('div', { className: 'mt-1', text: p.raw_text || '(binary stream isolated)' }),
        ])
      )
    : [
        el('div', { className: 'stripped-payload-box' }, [
          el('div', { text: detail.quarantine_reason || 'Isolated stream with no plain-text extraction.' }),
        ]),
      ];

  const xrayLayer = el('div', { className: 'peeler-xray-layer' }, [
    el('div', { className: 'row-between' }, [
      el('span', { className: 'mono', text: 'Original flagged content (plain-text isolated)' }),
      el('span', { className: 'badge badge-amber', text: `${payloads.length} extracted` }),
    ]),
    el('div', null, payloadNodes),
    el('div', { className: 'muted', text: 'Treated strictly as untrusted data outside model instructions.' }),
  ]);

  const cleanLayer = el('div', { className: 'peeler-clean-layer' }, [
    el('div', { className: 'row-between' }, [
      el('span', { className: 'mono', text: `Surrounding context · ${detail.raw_metadata?.source_uri || detail.artifact_id}` }),
      el('span', { className: 'badge badge-green', text: 'Sanitized context' }),
    ]),
    el('p', {
      className: 'mt-2',
      text: detail.clean_excerpt || '(No remaining surrounding text — entire file held in quarantine.)',
    }),
    el('div', { className: 'muted', text: 'Drag handle or use Arrow keys to compare context and flagged fragments.' }),
  ]);

  let syncingFrom = null;
  const syncScrollRatio = (src, dst, id) => {
    if (syncingFrom && syncingFrom !== id) return;
    syncingFrom = id;
    const maxSrc = src.scrollHeight - src.clientHeight;
    const maxDst = dst.scrollHeight - dst.clientHeight;
    if (maxSrc > 0 && maxDst > 0) dst.scrollTop = (src.scrollTop / maxSrc) * maxDst;
    window.requestAnimationFrame(() => { syncingFrom = null; });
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
      'aria-label': 'Compare surrounding context and flagged content',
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
          if (e.key === 'ArrowLeft') { e.preventDefault(); updateSplit(currentSplitPct - step); }
          else if (e.key === 'ArrowRight') { e.preventDefault(); updateSplit(currentSplitPct + step); }
          else if (e.key === 'Home') { e.preventDefault(); updateSplit(6); }
          else if (e.key === 'End') { e.preventDefault(); updateSplit(94); }
        },
      },
    },
    [
      xrayLayer,
      cleanLayer,
      el('div', { className: 'peeler-handle' }, [el('div', { className: 'peeler-knob', text: '↔' })]),
    ]
  );

  const uvSheet = el(
    'div',
    {
      className: 'xray-paper-sheet',
      hidden: scannerMode !== 'beam',
      cssVars: { '--beam-y': '35%' },
      events: {
        mousemove: (e) => {
          const rect = uvSheet.getBoundingClientRect();
          const y = Math.max(0, Math.min(rect.height - 76, e.clientY - rect.top - 38));
          setCssVar(uvSheet, '--beam-y', `${y.toFixed(0)}px`);
        },
      },
    },
    [
      el('div', { className: 'xray-vertical-beam' }),
      el('div', { className: 'row-between' }, [
        el('span', { className: 'mono', text: `Full stacked view · ${detail.artifact_id}` }),
        el('span', { className: 'badge badge-amber', text: `Risk ${riskScore.toFixed(2)}` }),
      ]),
      el('p', { className: 'mt-2', text: detail.clean_excerpt || '(No remaining clean excerpt)' }),
      el('div', null, payloadNodes.map((n) => n.cloneNode(true))),
    ]
  );

  return el('section', { className: 'surface-card' }, [
    el('div', { className: 'section-header' }, [
      el('div', null, [
        el('h2', { className: 'section-title', text: detail.raw_metadata?.source_uri || detail.artifact_id }),
        el('p', { className: 'section-caption', text: natureNote }),
      ]),
      el('div', { className: 'row-wrap' }, [
        el('button', {
          type: 'button',
          className: scannerMode === 'peeler' ? 'filter-pill is-active' : 'filter-pill',
          text: 'Split comparison',
          events: { click: () => store.setState({ scannerMode: 'peeler' }, 'quarantine') },
        }),
        el('button', {
          type: 'button',
          className: scannerMode === 'beam' ? 'filter-pill is-active' : 'filter-pill',
          text: 'Stacked context',
          events: { click: () => store.setState({ scannerMode: 'beam' }, 'quarantine') },
        }),
      ]),
    ]),
    peelerStage,
    uvSheet,
    el('div', { className: 'surface-card-muted mt-3 stack-sm' }, [
      el('div', { className: 'row-between' }, [
        el('strong', { text: 'Detection explanation' }),
        el('span', { className: riskScore >= 0.7 ? 'badge badge-red' : 'badge badge-amber', text: `${detail.status} · Risk ${riskScore.toFixed(2)}` }),
      ]),
      el('div', { className: 'muted', text: detail.quarantine_reason || 'Pattern matched inspection rules.' }),
      el(
        'div',
        { className: 'row-wrap' },
        rules.length
          ? rules.map((r) => el('span', { className: 'badge', text: r }))
          : [el('span', { className: 'badge', text: 'Isolated stream' })]
      ),
    ]),
  ]);
}

function buildDecisionRecordCard(appr, showToast) {
  const isPending = appr.status === 'PENDING';
  const badgeCls =
    appr.status === 'APPROVED' ? 'badge-green' : appr.status === 'REJECTED' ? 'badge-red' : 'badge-amber';
  const statusText =
    appr.status === 'APPROVED' ? 'Approved (safe draft written)' : appr.status === 'REJECTED' ? 'Rejected' : 'Pending decision';

  const noteInput = el('input', {
    type: 'text',
    id: `approvalNote-${appr.approval_id}`,
    name: `approval_note_${appr.approval_id}`,
    className: 'field-input',
    placeholder: 'Optional note recorded with your decision...',
    'aria-label': 'Review decision note',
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

  const decide = async (decision) => {
    if (submitting) return;
    submitting = true;
    if (approveBtn) approveBtn.disabled = true;
    if (rejectBtn) rejectBtn.disabled = true;
    noteInput.disabled = true;
    try {
      const note = approvalNoteDrafts.get(appr.approval_id) || noteInput.value || '';
      const updated = await api.decideApproval(appr.approval_id, decision, note);
      if (updated) {
        approvalNoteDrafts.delete(appr.approval_id);
        playSoundTick(decision === 'APPROVE' ? 'approve' : 'quarantine');
        showToast(
          decision === 'APPROVE'
            ? `Decision recorded: wrote safe local artifact (${updated.execution_artifact_path || 'outbox'})`
            : `Decision recorded: rejected ${appr.approval_id}`
        );
        const fresh = await api.listApprovals();
        if (fresh !== null) store.setState({ approvalsList: fresh }, 'quarantine');
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        const fresh = await api.listApprovals().catch(() => null);
        if (fresh !== null) store.setState({ approvalsList: fresh }, 'quarantine');
      }
      showToast(`Decision error: ${err.message}`);
      submitting = false;
      if (approveBtn) approveBtn.disabled = false;
      if (rejectBtn) rejectBtn.disabled = false;
      noteInput.disabled = false;
    }
  };

  if (isPending) {
    approveBtn = el('button', {
      type: 'button',
      className: 'btn btn-primary btn-sm',
      text: 'Approve Safe Handling',
      events: { click: () => decide('APPROVE') },
    });
    rejectBtn = el('button', {
      type: 'button',
      className: 'btn btn-danger btn-sm',
      text: 'Reject & Keep Isolated',
      events: { click: () => decide('REJECT') },
    });
  }

  return el('article', { className: 'surface-card-muted stack-sm' }, [
    el('div', { className: 'row-between' }, [
      el('div', null, [
        el('strong', { text: appr.proposed_action || appr.tool_name }),
        el('div', {
          className: 'mono muted',
          text: `ID: ${appr.approval_id} · Tool: ${appr.tool_name} · Source: ${appr.artifact_id || 'patrol'}`,
        }),
      ]),
      el('span', { className: `badge ${badgeCls}`, text: statusText }),
    ]),
    el('div', { className: 'muted', text: `Detection rationale: ${appr.rationale || 'Requires explicit review.'}` }),
    el('pre', { className: 'code-viewer-pre', text: JSON.stringify(appr.payload || {}, null, 2) }),
    appr.execution_artifact_path || appr.audit_seq !== null
      ? el('div', { className: 'row-between' }, [
          el('span', {
            className: 'mono muted',
            text: `Original classification preserved · Record: ${appr.execution_artifact_path || 'Kept isolated'} · Audit #${appr.audit_seq ?? 'n/a'}`,
          }),
        ])
      : null,
    isPending ? el('div', { className: 'row-wrap mt-1' }, [noteInput, approveBtn, rejectBtn]) : null,
  ]);
}
