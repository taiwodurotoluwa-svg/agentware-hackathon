/**
 * LitSentinel Application Shell Coordinator (`frontend/js/main.js`)
 *
 * Orchestrates:
 * - Fixed Charcoal Left Sidebar (10 Spec Pages + Help & Support + Operator Profile)
 * - Persistent Top Bar (Global Search across manuscripts/sources/claims/findings, Notifications, Contextual CTA)
 * - Live SSE connection (`js/sse.js`), auto-attach via `GET /api/v1/health`, and AbortController-safe refreshes
 * - Modals & Drawers: Confirmation Alertdialog for destructive/emergency controls, Record Forensics Drawer, Help Drawer
 */

import { el, clearNode, icon } from './dom.js';
import { store } from './store.js';
import { api, ApiError } from './api.js';
import { PatrolSSEClient } from './sse.js';
import { deriveFindings, deriveManuscripts, deriveAtlasSources, humanEventName } from './model.js';
import { renderMissionPage } from './pages/mission.js';
import { renderLibraryPage } from './pages/library.js';
import { renderUploadPage } from './pages/upload.js';
import { renderInvestigationsPage } from './pages/investigations.js';
import { renderQuarantinePage } from './pages/quarantine.js';
import { renderAtlasPage } from './pages/atlas.js';
import { renderChainPage } from './pages/chain.js';
import { renderReplayPage, renderTombstoneBanner, loadReplayRun, stopAutoPlay } from './pages/replay.js';
import { renderReportsPage } from './pages/reports.js';
import { renderSettingsPage } from './pages/settings.js';
import { initTactileMotion, playSoundTick } from './motion.js';

const PAGES = [
  'mission',
  'library',
  'upload',
  'investigations',
  'quarantine',
  'atlas',
  'chain',
  'replay',
  'reports',
  'settings',
];

let sseClient = null;
let toastTimer = null;
let lastFocusedBeforeModal = null;

export function showToast(message) {
  const container = document.getElementById('toastContainer');
  if (!container) return;
  clearNode(container);
  container.appendChild(el('div', { className: 'toast-card', text: message }));
  if (toastTimer) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => clearNode(container), 4200);
}

function getAppContext() {
  return {
    navigate,
    showToast,
    startPatrol: handleStartPatrol,
    triggerKill: handleKillSwitch,
    resetSandbox: handleResetSandbox,
    openPolicyDrawer,
    openEventDetails: openEventForensicsDrawer,
    openQuarantineArtifact: async (artifactId) => {
      store.setState({ selectedQuarantineId: artifactId }, 'quarantine');
      navigate('quarantine');
      try {
        const det = await api.getQuarantineDetail(artifactId);
        if (det !== null) store.setState({ quarantineDetail: det }, 'quarantine');
      } catch (err) {
        showToast(`Could not load artifact: ${err.message}`);
      }
    },
    requestConfirmation,
  };
}

/**
 * Switch active page cleanly across the 10 Research Investigation workspaces.
 * @param {string} pageId
 */
export function navigate(pageId) {
  if (!PAGES.includes(pageId)) pageId = 'mission';
  if (pageId !== 'replay') stopAutoPlay();

  closeSidebarMobile();
  closeTopPopovers();
  store.setState({ activePage: pageId }, 'nav');
  window.scrollTo({ top: 0, behavior: 'smooth' });

  for (const id of PAGES) {
    const navBtn = document.getElementById(`navBtn-${id}`);
    const pageSec = document.getElementById(`page-${id}`);
    const active = id === pageId;
    if (navBtn) {
      navBtn.classList.toggle('is-active', active);
      navBtn.setAttribute('aria-current', active ? 'page' : 'false');
    }
    if (pageSec) {
      pageSec.hidden = !active;
      if (active) {
        pageSec.removeAttribute('inert');
        pageSec.inert = false;
      } else {
        pageSec.setAttribute('inert', '');
        pageSec.inert = true;
      }
    }
  }

  renderActivePage(pageId);

  if (pageId === 'quarantine') refreshQuarantineAndApprovals();
  else if (['library', 'investigations', 'atlas', 'chain', 'reports'].includes(pageId)) refreshVaultAndDigest();
  else if (pageId === 'replay') refreshRunsAndReplay();
}

function renderActivePage(pageId = store.getState().activePage) {
  const sec = document.getElementById(`page-${pageId}`);
  if (!sec) return;
  const active = document.activeElement;
  const activeId = active && active.id && sec.contains(active) ? active.id : null;
  const activeSel = activeId && typeof active.selectionStart === 'number' ? active.selectionStart : null;

  const ctx = getAppContext();
  if (pageId === 'mission') renderMissionPage(sec, ctx);
  else if (pageId === 'library') renderLibraryPage(sec, ctx);
  else if (pageId === 'upload') renderUploadPage(sec, ctx);
  else if (pageId === 'investigations') renderInvestigationsPage(sec, ctx);
  else if (pageId === 'quarantine') renderQuarantinePage(sec, ctx);
  else if (pageId === 'atlas') renderAtlasPage(sec, ctx);
  else if (pageId === 'chain') renderChainPage(sec, ctx);
  else if (pageId === 'replay') renderReplayPage(sec, ctx);
  else if (pageId === 'reports') renderReportsPage(sec, ctx);
  else if (pageId === 'settings') renderSettingsPage(sec, ctx);

  if (activeId) {
    const restored = document.getElementById(activeId);
    if (restored && !restored.disabled) {
      restored.focus({ preventScroll: true });
      if (activeSel !== null && typeof restored.setSelectionRange === 'function') {
        try {
          restored.setSelectionRange(activeSel, activeSel);
        } catch (_e) {
          // ignore
        }
      }
    }
  }
}

function patchShellBadges(state) {
  const pulse = document.getElementById('brandPulseDot');
  const chip = document.getElementById('agentStatePill');
  const chipLbl = document.getElementById('stateStatusLabel');
  const sideSub = document.getElementById('sidebarStatusSub');
  const rail = document.getElementById('topProgressRail');

  if (pulse) {
    pulse.classList.toggle('is-running', state.runStatus === 'RUNNING');
    pulse.classList.toggle('is-killed', state.runStatus === 'KILLED' || state.runStatus === 'FAILED');
  }
  if (chip) chip.dataset.status = state.runStatus;
  if (chipLbl) {
    chipLbl.textContent =
      state.runStatus === 'RUNNING'
        ? `Inspecting · ${state.currentStage}`
        : state.runStatus === 'COMPLETED'
        ? 'Completed'
        : state.runStatus === 'KILLED'
        ? 'Interrupted'
        : 'Ready';
  }
  if (sideSub) sideSub.textContent = state.providerUsed || 'deterministic-offline';

  const pendingApprovals = (state.approvalsList || []).filter((a) => a.status === 'PENDING').length;
  const qCount = Math.max((state.quarantineList || []).length, pendingApprovals);
  const qBadge = document.getElementById('badgeQuarantineCount');
  if (qBadge) {
    qBadge.textContent = String(qCount);
    qBadge.hidden = qCount === 0;
  }

  const libCount = (state.vaultOverview?.papers || []).length;
  const libBadge = document.getElementById('badgeLibraryCount');
  if (libBadge) {
    libBadge.textContent = String(libCount);
    libBadge.hidden = libCount === 0;
  }

  const vAlerts =
    (state.vaultOverview?.retraction_alerts || []).length +
    (state.vaultOverview?.contradictions || []).length;
  const vBadge = document.getElementById('badgeVaultAlerts');
  if (vBadge) {
    vBadge.textContent = String(vAlerts);
    vBadge.hidden = vAlerts === 0;
  }

  const notifDot = document.getElementById('notificationsBadge');
  if (notifDot) notifDot.hidden = pendingApprovals + vAlerts === 0;

  if (rail) {
    const itemsDone = Number(state.budget?.items_done || 0);
    const itemsTot = Number(state.budget?.items_total || 0);
    const ratio = state.runStatus === 'COMPLETED' ? 1 : itemsTot > 0 ? Math.min(1, itemsDone / itemsTot) : 0;
    rail.style.setProperty('--progress', ratio.toFixed(3));
    rail.setAttribute('aria-valuenow', String(Math.round(ratio * 100)));
  }

  // Contextual Top Bar Actions per Page
  const ctxSlot = document.getElementById('topbarContextActions');
  if (ctxSlot) {
    clearNode(ctxSlot);
    if (state.activePage === 'investigations') {
      ctxSlot.appendChild(
        el('button', {
          type: 'button',
          className: 'btn btn-sm',
          text: 'Export Report',
          events: { click: () => navigate('reports') },
        })
      );
    } else if (state.activePage !== 'upload') {
      ctxSlot.appendChild(
        el('button', {
          type: 'button',
          className: 'btn btn-primary btn-sm',
          text: 'Upload Manuscript',
          events: { click: () => navigate('upload') },
        })
      );
    }
  }
}

/* ==========================================================================
   REST REFRESH HELPERS (AbortController + Null-Abort Protected)
   ========================================================================== */
async function refreshQuarantineAndApprovals() {
  try {
    const [qList, aList] = await Promise.all([api.listQuarantine(), api.listApprovals()]);
    if (qList === null && aList === null) return;

    const st = store.getState();
    const nextQList = Array.isArray(qList) ? qList : st.quarantineList;
    const nextAList = Array.isArray(aList) ? aList : st.approvalsList;
    let selId = st.selectedQuarantineId;
    let detail = st.quarantineDetail;

    if (nextQList.length > 0) {
      if (!selId || !nextQList.some((item) => item.artifact_id === selId)) {
        selId = nextQList[0].artifact_id;
      }
      const fetchedDetail = await api.getQuarantineDetail(selId);
      if (fetchedDetail !== null) detail = fetchedDetail;
    } else if (Array.isArray(qList)) {
      selId = null;
      detail = null;
    }

    store.setState(
      {
        quarantineList: nextQList,
        selectedQuarantineId: selId,
        quarantineDetail: detail,
        approvalsList: nextAList,
      },
      'quarantine'
    );
  } catch (err) {
    console.error('[Quarantine refresh error]', err);
  }
}

async function refreshVaultAndDigest() {
  try {
    const [overview, digest] = await Promise.all([api.getVaultOverview(), api.getLatestDigest()]);
    if (overview === null && digest === null) return;
    const st = store.getState();
    store.setState(
      {
        vaultOverview: overview || st.vaultOverview,
        latestDigest: digest || st.latestDigest,
        health: overview && overview.counts ? { ...st.health, vault_counts: overview.counts } : st.health,
      },
      ['vault', 'library', 'investigations', 'atlas', 'chain', 'reports']
    );
  } catch (err) {
    console.error('[Vault refresh error]', err);
  }
}

async function refreshRunsAndReplay() {
  try {
    const runsRes = await api.listRuns(50, 0);
    if (!runsRes || !Array.isArray(runsRes.runs)) return;
    const runs = runsRes.runs;
    store.setState({ runsList: runs }, 'replay');
    const st = store.getState();
    const stillExists = st.replayRunId && runs.some((r) => r.run_id === st.replayRunId);
    const activeNewestId = runs[0]?.run_id || null;
    const targetId = stillExists ? st.replayRunId : activeNewestId;
    if (targetId) await loadReplayRun(targetId);
    else store.setState({ replayRunId: null, replayEvents: [], replayIndex: 0, verifyResult: null }, 'replay');
  } catch (err) {
    console.error('[Runs refresh error]', err);
  }
}

async function refreshAllState() {
  try {
    const h = await api.getHealth();
    if (h) {
      store.setState({ health: h, providerUsed: h.active_provider || store.getState().providerUsed }, 'telemetry');
    }
  } catch (_e) {
    // ignore
  }
  await Promise.all([refreshQuarantineAndApprovals(), refreshVaultAndDigest(), refreshRunsAndReplay()]);
}

/* ==========================================================================
   INSPECTION LIFECYCLE & SSE STREAM
   ========================================================================== */
async function handleStartPatrol() {
  const st = store.getState();
  if (st.runStatus === 'RUNNING') return;
  try {
    const res = await api.startPatrol({
      mode: st.selectedMode,
      provider: st.selectedProvider,
      fresh: st.freshOnStart,
    });
    if (res) {
      store.resetLiveAuditStream();
      store.setState(
        {
          runId: res.run_id,
          runStatus: 'RUNNING',
          currentStage: 'POLL',
          stageLabel: 'Starting inspection',
          tombstone: null,
          budget: { ...st.budget, steps_used: 0, tokens_used: 0, cost_usd: 0, items_done: 0, items_total: res.queued_items || 0, items_quarantined: 0 },
        },
        ['telemetry', 'upload', 'mission']
      );
      connectRunStream(res.run_id, -1);
      showToast(`Started inspection ${res.run_id}`);
    }
  } catch (err) {
    if (err instanceof ApiError && (err.status === 409 || err.status === 423)) {
      await refreshAllState();
    }
    showToast(`Could not start inspection: ${err.message}`);
  }
}

async function handleKillSwitch(mode = 'halt_keep_checkpoints') {
  const st = store.getState();
  try {
    const res = await api.triggerKill({ run_id: st.runId, mode, reason: 'operator_halt' });
    if (sseClient) {
      sseClient.close();
      sseClient = null;
    }
    playSoundTick('kill');
    if (res) {
      store.setState(
        {
          runStatus: 'KILLED',
          currentStage: 'KILLED',
          stageLabel: `Halted in ${res.kill_latency_ms}ms`,
          tombstone: res,
          health: { ...st.health, kill_latched: true, active_run_id: null },
        },
        ['telemetry', 'tombstone', 'settings']
      );
      showToast(`Inspection halted cleanly in ${res.kill_latency_ms}ms`);
      await refreshAllState();
    }
  } catch (err) {
    showToast(`Emergency halt failed: ${err.message}`);
  }
}

async function handleResetAndResume(runId) {
  try {
    await api.resetKillLatch();
    const res = await api.resumeRun(runId);
    if (res) {
      store.setState(
        {
          runId: res.run_id,
          runStatus: 'RUNNING',
          currentStage: 'POLL',
          tombstone: null,
          health: { ...store.getState().health, kill_latched: false, active_run_id: res.run_id },
        },
        ['telemetry', 'tombstone']
      );
      connectRunStream(res.run_id, -1);
      showToast(`Resumed inspection ${res.run_id}`);
    }
  } catch (err) {
    showToast(`Resume failed: ${err.message}`);
  }
}

async function handleResetSandbox() {
  stopAutoPlay();
  try {
    const res = await api.resetSandbox();
    if (res) {
      store.resetLiveAuditStream();
      store.openAccordions.clear();
      store.flippedCards.clear();
      store.setState(
        {
          runId: null,
          runStatus: 'IDLE',
          currentStage: 'IDLE',
          tombstone: null,
          stagedFileMeta: null,
          selectedPaperCitekey: null,
          selectedFindingKey: null,
          quarantineList: [],
          selectedQuarantineId: null,
          quarantineDetail: null,
          approvalsList: [],
          vaultOverview: { papers: [], retraction_alerts: [], blast_radius: [], contradictions: [], deadlines: [], bibtex: '', counts: res.vault_counts || {} },
          latestDigest: null,
          runsList: [],
          replayRunId: null,
          replayEvents: [],
          replayIndex: 0,
          verifyResult: null,
          health: { ...store.getState().health, active_run_id: null, kill_latched: false, vault_counts: res.vault_counts || {} },
        },
        '*'
      );
      await refreshAllState();
      showToast('Sandbox storage reset cleanly.');
    }
  } catch (err) {
    showToast(`Reset failed: ${err.message}`);
  }
}

function connectRunStream(runId, afterSeq = -1) {
  if (sseClient) sseClient.close();
  sseClient = new PatrolSSEClient({
    onSnapshot: (snap) => {
      store.setState(
        {
          runId: snap.run_id,
          runStatus: snap.status,
          providerUsed: snap.provider_used || store.getState().providerUsed,
          budget: { ...store.getState().budget, ...(snap.budget_snapshot || {}) },
        },
        ['telemetry', 'upload']
      );
    },
    onStage: (st) => {
      store.setState({ currentStage: st.stage, stageLabel: st.label || st.stage }, ['telemetry', 'upload']);
    },
    onAudit: (ev) => {
      if (store.appendAuditEvent(ev)) {
        if (ev.event_type === 'ARTIFACT_QUARANTINED') playSoundTick('quarantine');
        store.setState({}, ['mission', 'replay']);
      }
    },
    onBudget: (b) => {
      store.setState({ budget: { ...store.getState().budget, ...b } }, 'telemetry');
    },
    onVaultUpdated: () => refreshAllState(),
    onTerminal: async (term) => {
      store.setState(
        {
          runStatus: term.status,
          currentStage: term.status === 'COMPLETED' ? 'COMMIT' : term.status === 'KILLED' ? 'KILLED' : store.getState().currentStage,
          budget: { ...store.getState().budget, ...(term.budget_snapshot || {}) },
          health: { ...store.getState().health, active_run_id: null },
        },
        ['telemetry', 'upload']
      );
      if (term.status === 'COMPLETED') playSoundTick('approve');
      await refreshAllState();
      showToast(`Inspection ${term.run_id} finished (${term.status})`);
    },
    onFallbackPoll: async (rid, lastSeq) => {
      const [runsRes, entries] = await Promise.all([
        api.listRuns(10, 0).catch(() => null),
        api.getRunAudit(rid, 'poll_audit').catch(() => null),
      ]);
      if (Array.isArray(entries)) {
        for (const ev of entries) if (ev.seq > lastSeq) store.appendAuditEvent(ev);
      }
      const match = runsRes && Array.isArray(runsRes.runs) ? runsRes.runs.find((r) => r.run_id === rid) : null;
      if (match && match.status !== 'RUNNING') {
        if (sseClient) sseClient.close();
        store.setState({ runStatus: match.status }, ['telemetry', 'upload']);
        await refreshAllState();
      }
    },
  });
  sseClient.connect(runId, afterSeq);
}

/* ==========================================================================
   GLOBAL SEARCH, NOTIFICATIONS, DRAWERS & SECURITY CONFIRMATION DIALOG
   ========================================================================== */
function renderGlobalSearchPopover(query) {
  const pop = document.getElementById('globalSearchResults');
  if (!pop) return;
  const q = String(query || '').trim().toLowerCase();
  if (!q) {
    pop.hidden = true;
    pop.setAttribute('inert', '');
    pop.inert = true;
    clearNode(pop);
    return;
  }

  const st = store.getState();
  const hits = [];
  for (const m of deriveManuscripts(st)) {
    if (`${m.title} ${m.authors.join(' ')} ${m.citekey}`.toLowerCase().includes(q)) {
      hits.push({
        type: 'Manuscript',
        label: m.title,
        sub: `${m.citekey} · ${m.status}`,
        action: () => {
          store.setState({ selectedPaperCitekey: m.citekey }, 'investigations');
          navigate('investigations');
        },
      });
    }
  }
  for (const f of deriveFindings(st)) {
    if (`${f.title} ${f.category} ${f.summary}`.toLowerCase().includes(q)) {
      hits.push({
        type: f.category,
        label: f.title,
        sub: f.manuscriptTitle,
        action: () => {
          if (f.targetPage === 'quarantine' && f.artifactId) getAppContext().openQuarantineArtifact(f.artifactId);
          else {
            store.setState({ selectedPaperCitekey: f.manuscriptId, selectedFindingKey: f.key }, 'investigations');
            navigate(f.targetPage || 'investigations');
          }
        },
      });
    }
  }
  for (const s of deriveAtlasSources(st)) {
    if (`${s.title} ${s.author} ${s.doi}`.toLowerCase().includes(q)) {
      hits.push({
        type: 'Source',
        label: s.title,
        sub: s.verificationStatus,
        action: () => {
          store.setState({ selectedAtlasSourceId: s.id }, 'atlas');
          navigate('atlas');
        },
      });
    }
  }

  clearNode(pop);
  if (!hits.length) {
    pop.appendChild(el('div', { className: 'muted p-3', text: `No matching manuscripts, sources, or findings for "${q}".` }));
  } else {
    for (const h of hits.slice(0, 8)) {
      pop.appendChild(
        el('button', {
          type: 'button',
          className: 'popover-item',
          role: 'option',
          events: {
            click: () => {
              const inp = document.getElementById('globalSearchInput');
              if (inp) inp.value = '';
              h.action();
            },
          },
        }, [
          el('span', { className: 'badge', text: h.type }),
          el('strong', { text: h.label }),
          el('span', { className: 'muted', text: h.sub }),
        ])
      );
    }
  }
  pop.hidden = false;
  pop.removeAttribute('inert');
  pop.inert = false;
}

function toggleNotificationsPopover() {
  const pop = document.getElementById('notificationsPopover');
  const btn = document.getElementById('notificationsBtn');
  if (!pop || !btn) return;
  const open = pop.hidden;
  closeTopPopovers();
  if (!open) return;

  const st = store.getState();
  const findings = deriveFindings(st).filter((f) => !f.resolved);
  clearNode(pop);
  pop.appendChild(el('div', { className: 'section-title p-3', text: `Attention items (${findings.length})` }));
  if (!findings.length) {
    pop.appendChild(el('div', { className: 'muted p-3', text: 'No unread integrity alerts or pending approvals.' }));
  } else {
    for (const f of findings.slice(0, 6)) {
      pop.appendChild(
        el('button', {
          type: 'button',
          className: 'popover-item',
          events: {
            click: () => {
              if (f.targetPage === 'quarantine' && f.artifactId) getAppContext().openQuarantineArtifact(f.artifactId);
              else {
                store.setState({ selectedPaperCitekey: f.manuscriptId, selectedFindingKey: f.key }, 'investigations');
                navigate('investigations');
              }
            },
          },
        }, [
          el('span', { className: `badge badge-${f.severity}`, text: f.category }),
          el('strong', { text: f.title }),
          el('span', { className: 'muted', text: f.reviewStatus }),
        ])
      );
    }
  }
  pop.hidden = false;
  pop.removeAttribute('inert');
  pop.inert = false;
  btn.setAttribute('aria-expanded', 'true');
}

function closeTopPopovers() {
  const sPop = document.getElementById('globalSearchResults');
  const nPop = document.getElementById('notificationsPopover');
  const nBtn = document.getElementById('notificationsBtn');
  if (sPop) { sPop.hidden = true; sPop.setAttribute('inert', ''); sPop.inert = true; }
  if (nPop) { nPop.hidden = true; nPop.setAttribute('inert', ''); nPop.inert = true; }
  if (nBtn) nBtn.setAttribute('aria-expanded', 'false');
}

function openEventForensicsDrawer(entry) {
  const drawer = document.getElementById('forensicsDrawer');
  const backdrop = document.getElementById('drawerBackdrop');
  if (!drawer || !backdrop) return;
  lastFocusedBeforeModal = document.activeElement;
  closeAllOverlays();
  clearNode(drawer);

  drawer.appendChild(
    el('div', { className: 'row-between' }, [
      el('h2', { className: 'section-title', text: `${humanEventName(entry.event_type)} (#${entry.seq})` }),
      el('button', { type: 'button', className: 'btn btn-sm', text: 'Close', events: { click: () => closeAllOverlays() } }),
    ])
  );
  drawer.appendChild(el('p', { text: entry.summary || '' }));
  drawer.appendChild(
    el('div', { className: 'surface-card-muted stack-sm mono' }, [
      el('div', { text: `Event type : ${entry.event_type}` }),
      el('div', { text: `Stage      : ${entry.stage}` }),
      el('div', { text: `Tool       : ${entry.tool_name || 'Core pipeline'}` }),
      el('div', { text: `Artifact   : ${entry.artifact_id || 'None'}` }),
      el('div', { text: `prev_hash  : ${entry.prev_hash || 'GENESIS'}` }),
      el('div', { text: `entry_hash : ${entry.entry_hash || ''}` }),
    ])
  );
  drawer.appendChild(el('pre', { className: 'code-viewer-pre', text: JSON.stringify(entry, null, 2) }));

  backdrop.hidden = false;
  drawer.hidden = false;
  drawer.removeAttribute('inert');
  drawer.inert = false;
  drawer.querySelector('button')?.focus();
}

async function openPolicyDrawer() {
  const drawer = document.getElementById('helpDrawer');
  const backdrop = document.getElementById('drawerBackdrop');
  if (!drawer || !backdrop) return;
  lastFocusedBeforeModal = document.activeElement;
  closeAllOverlays();
  clearNode(drawer);
  drawer.appendChild(
    el('div', { className: 'row-between' }, [
      el('h2', { className: 'section-title', text: 'Policy & Watchlist Rules' }),
      el('button', { type: 'button', className: 'btn btn-sm', text: 'Close', events: { click: () => closeAllOverlays() } }),
    ])
  );
  try {
    const policy = await api.getPolicy();
    if (policy) {
      drawer.appendChild(el('pre', { className: 'code-viewer-pre', text: JSON.stringify(policy, null, 2) }));
    }
  } catch (err) {
    drawer.appendChild(el('div', { className: 'badge badge-red', text: err.message }));
  }
  backdrop.hidden = false;
  drawer.hidden = false;
  drawer.removeAttribute('inert');
  drawer.inert = false;
  drawer.querySelector('button')?.focus();
}

function openHelpDrawer() {
  const drawer = document.getElementById('helpDrawer');
  const backdrop = document.getElementById('drawerBackdrop');
  if (!drawer || !backdrop) return;
  lastFocusedBeforeModal = document.activeElement;
  closeAllOverlays();
  clearNode(drawer);
  drawer.appendChild(
    el('div', { className: 'row-between' }, [
      el('h2', { className: 'section-title', text: 'Help & Investigation Guide' }),
      el('button', { type: 'button', className: 'btn btn-sm', text: 'Close', events: { click: () => closeAllOverlays() } }),
    ])
  );
  drawer.appendChild(
    el('p', {
      className: 'muted',
      text: 'LitSentinel reveals a manuscript’s second reading: start in Upload & Setup, investigate findings inline inside Investigations, review isolated prompts in Quarantine & Approvals, explore source dependencies in Evidence Atlas & Integrity Chain, verify history in Audit Replay, and export reports in Report & Export.',
    })
  );
  backdrop.hidden = false;
  drawer.hidden = false;
  drawer.removeAttribute('inert');
  drawer.inert = false;
  drawer.querySelector('button')?.focus();
}

function requestConfirmation({ title, message, confirmLabel, onConfirm }) {
  const dlg = document.getElementById('confirmDialog');
  const backdrop = document.getElementById('drawerBackdrop');
  if (!dlg || !backdrop) return;
  lastFocusedBeforeModal = document.activeElement;
  closeAllOverlays();
  clearNode(dlg);

  dlg.appendChild(el('h2', { id: 'confirmDialogTitle', className: 'section-title', text: title }));
  dlg.appendChild(el('p', { className: 'muted', text: message }));
  dlg.appendChild(
    el('div', { className: 'row-wrap mt-2' }, [
      el('button', {
        type: 'button',
        className: 'btn btn-danger',
        text: confirmLabel || 'Confirm',
        events: {
          click: async () => {
            closeAllOverlays();
            if (onConfirm) await onConfirm();
          },
        },
      }),
      el('button', {
        type: 'button',
        className: 'btn',
        text: 'Cancel',
        events: { click: () => closeAllOverlays() },
      }),
    ])
  );

  backdrop.hidden = false;
  dlg.hidden = false;
  dlg.removeAttribute('inert');
  dlg.inert = false;
  dlg.querySelector('button')?.focus();
}

function closeAllOverlays() {
  const backdrop = document.getElementById('drawerBackdrop');
  if (backdrop) backdrop.hidden = true;
  for (const id of ['forensicsDrawer', 'helpDrawer', 'confirmDialog']) {
    const node = document.getElementById(id);
    if (node) {
      node.hidden = true;
      node.setAttribute('inert', '');
      node.inert = true;
    }
  }
  if (lastFocusedBeforeModal && typeof lastFocusedBeforeModal.focus === 'function') {
    lastFocusedBeforeModal.focus();
    lastFocusedBeforeModal = null;
  }
}

function openSidebarMobile() {
  const sb = document.getElementById('appSidebar');
  const bd = document.getElementById('sidebarBackdrop');
  const btn = document.getElementById('mobileMenuBtn');
  if (sb) sb.classList.add('is-open');
  if (bd) bd.hidden = false;
  if (btn) btn.setAttribute('aria-expanded', 'true');
}

function closeSidebarMobile() {
  const sb = document.getElementById('appSidebar');
  const bd = document.getElementById('sidebarBackdrop');
  const btn = document.getElementById('mobileMenuBtn');
  if (sb) sb.classList.remove('is-open');
  if (bd) bd.hidden = true;
  if (btn) btn.setAttribute('aria-expanded', 'false');
}

function wireGlobalShell() {
  // Inject crisp createElementNS Lucide icons into sidebar slots
  for (const slot of document.querySelectorAll('[data-icon-slot]')) {
    clearNode(slot);
    slot.appendChild(icon(slot.dataset.iconSlot, 16));
  }

  for (const btn of document.querySelectorAll('.nav-item[data-page]')) {
    btn.addEventListener('click', () => navigate(btn.dataset.page));
  }
  for (const a of document.querySelectorAll('[data-nav]')) {
    a.addEventListener('click', (e) => {
      e.preventDefault();
      navigate(a.dataset.nav);
    });
  }

  document.getElementById('mobileMenuBtn')?.addEventListener('click', openSidebarMobile);
  document.getElementById('sidebarCloseBtn')?.addEventListener('click', closeSidebarMobile);
  document.getElementById('sidebarBackdrop')?.addEventListener('click', closeSidebarMobile);
  document.getElementById('helpSupportBtn')?.addEventListener('click', openHelpDrawer);
  document.getElementById('operatorProfileBtn')?.addEventListener('click', () => navigate('settings'));
  document.getElementById('topbarProfileBtn')?.addEventListener('click', () => navigate('settings'));
  document.getElementById('notificationsBtn')?.addEventListener('click', toggleNotificationsPopover);
  document.getElementById('drawerBackdrop')?.addEventListener('click', closeAllOverlays);

  const searchInp = document.getElementById('globalSearchInput');
  if (searchInp) {
    searchInp.addEventListener('input', (e) => renderGlobalSearchPopover(e.target.value));
    searchInp.addEventListener('focus', (e) => {
      if (e.target.value) renderGlobalSearchPopover(e.target.value);
    });
  }

  document.addEventListener('click', (e) => {
    if (!e.target.closest('.global-search-wrap') && !e.target.closest('.popover-anchor')) {
      closeTopPopovers();
    }
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      closeTopPopovers();
      closeAllOverlays();
      closeSidebarMobile();
    }
  });

  window.addEventListener('resize', () => {
    if (window.innerWidth > 1120) {
      closeSidebarMobile();
    }
  });
}

async function bootstrap() {
  wireGlobalShell();
  initTactileMotion();

  store.subscribe('*', (state) => {
    patchShellBadges(state);
    renderTombstoneBanner({ onResetAndResume: handleResetAndResume });
    renderActivePage(state.activePage);
  });

  renderActivePage('mission');

  try {
    const health = await api.getHealth();
    if (health) {
      store.setState({ health, providerUsed: health.active_provider || 'deterministic-offline' }, 'telemetry');
      if (health.active_run_id) {
        store.setState({ runId: health.active_run_id, runStatus: 'RUNNING' }, 'telemetry');
        connectRunStream(health.active_run_id, -1);
        await refreshAllState();
      } else {
        const [runsRes] = await Promise.all([
          api.listRuns(50, 0),
          refreshQuarantineAndApprovals(),
          refreshVaultAndDigest(),
        ]);
        if (runsRes && Array.isArray(runsRes.runs) && runsRes.runs.length > 0) {
          const latest = runsRes.runs[0];
          const [entries, verify] = await Promise.all([
            api.getRunAudit(latest.run_id),
            api.verifyRunAudit(latest.run_id, null),
          ]);
          if (Array.isArray(entries)) {
            for (const ev of entries) store.appendAuditEvent(ev);
          }
          store.setState(
            {
              runId: latest.run_id,
              runStatus: latest.status,
              currentStage: latest.status === 'COMPLETED' ? 'COMMIT' : latest.status === 'KILLED' ? 'KILLED' : 'IDLE',
              providerUsed: latest.provider_used || health.active_provider,
              budget: { ...store.getState().budget, ...(latest.budget_snapshot || {}) },
              runsList: runsRes.runs,
              replayRunId: latest.run_id,
              replayEvents: Array.isArray(entries) ? entries : [],
              replayIndex: Array.isArray(entries) ? Math.max(0, entries.length - 1) : 0,
              verifyResult: verify || null,
            },
            '*'
          );
        }
      }
    }
  } catch (err) {
    console.error('[Bootstrap error]', err);
  }
}

document.addEventListener('DOMContentLoaded', bootstrap);
